package bridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	headerSessionID       = "Mcp-Session-Id"
	headerProtocolVersion = "Mcp-Protocol-Version"
	// MaxMessageBytes bounds one JSON-RPC message from the remote server.
	MaxMessageBytes = 64 << 20
	maxErrorExcerpt = 200
	// Protocol 2026-07-28 (SEP-2575) removes initialize and the standalone GET stream.
	firstVersionWithoutStandaloneStream = "2026-07-28"
	closeGrace                          = 5 * time.Second
)

// ErrSessionExpired reports that the remote server answered 404 for an
// established session. The MCP client must start a new session.
var ErrSessionExpired = errors.New("remote MCP session expired")

// ErrProxyAuthRequired reports that the proxy answered CONNECT with 407. The
// bridge sends only Basic credentials, from the proxy URL.
var ErrProxyAuthRequired = errors.New("proxy authentication required")

var errProxyConnect = errors.New("proxy CONNECT failed")

// Remote is an mcp.Connection to a Streamable HTTP MCP endpoint.
type Remote struct {
	url    string
	client *http.Client
	log    *slog.Logger

	ctx      context.Context
	cancel   context.CancelFunc
	closing  chan struct{}
	incoming chan jsonrpc.Message

	goroutines sync.WaitGroup
	unaccepted sync.WaitGroup

	mu              sync.Mutex
	sessionID       string
	protocolVersion string
	initAccepted    chan struct{}
	closed          bool

	failOnce  sync.Once
	failed    chan struct{}
	failErr   error
	closeOnce sync.Once

	initStatus func(status int) (keep bool)
}

var _ mcp.Connection = (*Remote)(nil)

const noResponse = 0

// NewHTTPClient returns the client the bridge uses for the remote server and
// sign-in. It connects through the proxy that proxy returns for each request,
// or directly when proxy is nil. It trusts rootCAs, or the operating system's
// trust store when rootCAs is nil. It bounds connection setup but not response
// time, because a tool call's SSE response stays open until the tool finishes.
// It refuses redirects so requests reach only the configured URL. Its errors
// from the proxy's CONNECT exchange and from TLS handshakes carry sentinels
// that classify matches.
func NewHTTPClient(proxy func(*http.Request) (*url.URL, error), rootCAs *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &tracedTransport{
			Transport: &http.Transport{
				Proxy:                  proxy,
				OnProxyConnectResponse: checkProxyConnect,
				DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootCAs},
				TLSHandshakeTimeout:    10 * time.Second,
				IdleConnTimeout:        90 * time.Second,
				MaxIdleConnsPerHost:    8,
				ExpectContinueTimeout:  time.Second,
				ForceAttemptHTTP2:      true,
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not allowed")
		},
	}
}

func checkProxyConnect(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusProxyAuthRequired:
		return ErrProxyAuthRequired
	}
	return fmt.Errorf("%w: HTTP %d", errProxyConnect, resp.StatusCode)
}

func NewRemote(url string, client *http.Client, log *slog.Logger) *Remote {
	ctx, cancel := context.WithCancel(context.Background())
	return &Remote{
		url:      url,
		client:   client,
		log:      log,
		ctx:      ctx,
		cancel:   cancel,
		closing:  make(chan struct{}),
		incoming: make(chan jsonrpc.Message, 64),
		failed:   make(chan struct{}),
	}
}

// Read returns the next message from the remote server. Messages that
// arrived before a failure are returned before the failure.
func (r *Remote) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case msg := <-r.incoming:
		return msg, nil
	default:
	}
	select {
	case msg := <-r.incoming:
		return msg, nil
	case <-r.failed:
		return nil, r.failErr
	case <-r.closing:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Write posts msg to the remote server in the background and returns at
// once, so a slow remote never stops the bridge from reading the host.
func (r *Remote) Write(_ context.Context, msg jsonrpc.Message) error {
	select {
	case <-r.failed:
		return r.failErr
	default:
	}
	req, _ := msg.(*jsonrpc.Request)
	call := req
	if call != nil && !call.IsCall() {
		call = nil
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return net.ErrClosed
	}
	// Later messages wait until the server accepts initialize and then
	// notifications/initialized, so they reach it in the order the host sent.
	waitFor := r.initAccepted
	var initDone chan struct{}
	switch {
	case call != nil && call.Method == "initialize":
		waitFor = nil
		initDone = make(chan struct{})
	case call == nil && req != nil && req.Method == "notifications/initialized":
		initDone = make(chan struct{})
	}
	if initDone != nil {
		r.initAccepted = initDone
	}
	if call == nil {
		r.unaccepted.Add(1)
	}
	r.goroutines.Add(1)
	r.mu.Unlock()

	go func() {
		defer r.goroutines.Done()
		accepted := sync.OnceFunc(func() {
			if call == nil {
				r.unaccepted.Done()
			}
			if initDone != nil {
				close(initDone)
			}
		})
		defer accepted()
		if waitFor != nil && !isClosed(waitFor) {
			// Close delivers pending notifications and responses, so only
			// requests give up here. waitFor always closes: the message it
			// gates is posted or abandoned, and Close cancels slow posts.
			if call == nil {
				<-waitFor
			} else {
				select {
				case <-waitFor:
				case <-r.closing:
					return
				}
			}
		}
		r.post(msg, call, accepted)
	}()
	return nil
}

// Close delivers pending notifications and responses, ends the remote
// session with DELETE, stops all streams, and waits for every goroutine.
// It returns the fatal error that ended the connection, if there was one,
// including one that happened while Close delivered pending messages.
func (r *Remote) Close() error {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		close(r.closing)
		waitGrace(&r.unaccepted, r.cancel, r.log)
		if id := r.session(); id != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			req, err := http.NewRequestWithContext(ctx, http.MethodDelete, r.url, nil)
			if err == nil {
				r.setHeaders(req)
				if resp, err := r.client.Do(req); err != nil {
					r.log.Warn("delete session failed", "err", err, classAttr(err))
				} else {
					resp.Body.Close()
				}
			}
			cancel()
		}
		r.cancel()
		r.goroutines.Wait()
		r.client.CloseIdleConnections()
	})
	if isClosed(r.failed) {
		return r.failErr
	}
	return nil
}

func waitGrace(unaccepted *sync.WaitGroup, cancel context.CancelFunc, log *slog.Logger) {
	done := make(chan struct{})
	go func() {
		unaccepted.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeGrace):
		log.Warn("notifications or responses were not delivered before shutdown")
		cancel()
		<-done
	}
}

func (r *Remote) SessionID() string { return r.session() }

func (r *Remote) session() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionID
}

func (r *Remote) setHeaders(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessionID != "" {
		req.Header.Set(headerSessionID, r.sessionID)
	}
	if r.protocolVersion != "" {
		req.Header.Set(headerProtocolVersion, r.protocolVersion)
	}
}

func (r *Remote) fail(err error) {
	r.failOnce.Do(func() {
		r.log.Error("remote connection failed", "err", err, classAttr(err))
		r.failErr = err
		close(r.failed)
	})
}

func (r *Remote) deliver(msg jsonrpc.Message) {
	select {
	case r.incoming <- msg:
	case <-r.ctx.Done():
	}
}

// post sends msg and handles the failure. Close cancels r.ctx once a
// notification's status arrives, so the failure the status means can come
// after the cancel. A fatal one still ends the connection.
func (r *Remote) post(msg jsonrpc.Message, call *jsonrpc.Request, accepted func()) {
	err := r.doPost(msg, call, accepted)
	if err == nil || r.ctx.Err() != nil && !fatal(err) {
		return
	}
	r.log.Warn("remote request failed", "msg", describe(msg), "err", err, classAttr(err))
	if call != nil {
		r.deliver(errorResponse(call.ID, err))
	}
	if fatal(err) {
		r.fail(err)
	}
}

func fatal(err error) bool {
	return errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrProxyAuthRequired)
}

func (r *Remote) doPost(msg jsonrpc.Message, call *jsonrpc.Request, accepted func()) error {
	body, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(r.ctx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	r.setHeaders(req)
	isInit := call != nil && call.Method == "initialize"
	resp, err := r.client.Do(req)
	if err != nil {
		if isInit && r.initStatus != nil {
			r.initStatus(noResponse)
		}
		return err
	}
	defer resp.Body.Close()
	if isInit && r.initStatus != nil && !r.initStatus(resp.StatusCode) {
		return nil
	}
	if isInit && resp.StatusCode/100 == 2 {
		if id := resp.Header.Get(headerSessionID); id != "" {
			r.mu.Lock()
			r.sessionID = id
			r.mu.Unlock()
		}
	}
	accepted()

	if resp.StatusCode/100 != 2 {
		return r.handleErrorStatus(resp, call, req.Header.Get(headerSessionID) != "")
	}
	if call == nil {
		return nil
	}
	answered := false
	err = readBody(resp, func(m jsonrpc.Message) error {
		if res, ok := m.(*jsonrpc.Response); ok {
			if res.ID != call.ID {
				r.log.Warn("dropped a response for another request", "want", call.ID.Raw(), "got", res.ID.Raw())
				return nil
			}
			answered = true
			if res.Result == nil && res.Error == nil {
				return errors.New("remote response has neither result nor error")
			}
			if isInit {
				r.recordProtocolVersion(res)
			}
			r.deliver(res)
			return errStopStream
		}
		r.deliver(m)
		return nil
	})
	if errors.Is(err, errStopStream) {
		err = nil
	}
	if err != nil {
		return err
	}
	if !answered {
		return errors.New("response stream ended without a reply")
	}
	if isInit {
		r.startStandaloneStream()
	}
	return nil
}

func (r *Remote) handleErrorStatus(resp *http.Response, call *jsonrpc.Request, hadSession bool) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, MaxMessageBytes))
	data = bytes.TrimSpace(data)
	if call != nil {
		msg, err := jsonrpc.DecodeMessage(data)
		if res, ok := msg.(*jsonrpc.Response); err == nil && ok && res.ID == call.ID && res.Error != nil {
			r.deliver(res)
			return nil
		}
	}
	if resp.StatusCode == http.StatusNotFound && hadSession {
		return ErrSessionExpired
	}
	if len(data) > maxErrorExcerpt {
		data = data[:maxErrorExcerpt]
	}
	return fmt.Errorf("HTTP %s: %q", resp.Status, data)
}

func (r *Remote) recordProtocolVersion(res *jsonrpc.Response) {
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if res.Error != nil || json.Unmarshal(res.Result, &result) != nil {
		return
	}
	r.mu.Lock()
	r.protocolVersion = result.ProtocolVersion
	r.mu.Unlock()
	r.log.Info("remote session initialized", "protocol_version", result.ProtocolVersion, "session", r.session() != "")
}

func (r *Remote) startStandaloneStream() {
	r.mu.Lock()
	version := r.protocolVersion
	r.mu.Unlock()
	if version == "" || version >= firstVersionWithoutStandaloneStream {
		return
	}
	r.goroutines.Add(1)
	go func() {
		defer r.goroutines.Done()
		err := r.standaloneStream()
		if r.ctx.Err() != nil || err == nil {
			return
		}
		if fatal(err) {
			r.fail(err)
			return
		}
		r.log.Warn("standalone SSE stream ended; server-initiated notifications outside a request are no longer received", "err", err, classAttr(err))
	}()
}

func (r *Remote) standaloneStream() error {
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	r.setHeaders(req)
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusMethodNotAllowed:
		r.log.Info("remote server does not offer a standalone SSE stream")
		return nil
	case resp.StatusCode == http.StatusNotFound && req.Header.Get(headerSessionID) != "":
		return ErrSessionExpired
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	return readBody(resp, func(m jsonrpc.Message) error {
		r.deliver(m)
		return nil
	})
}

var errStopStream = errors.New("stop stream")

func readBody(resp *http.Response, onMsg func(jsonrpc.Message) error) error {
	decode := func(data []byte) error {
		msg, err := jsonrpc.DecodeMessage(data)
		if err != nil {
			return fmt.Errorf("decode remote message: %w", err)
		}
		return onMsg(msg)
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch mediaType {
	case "application/json":
		data, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessageBytes+1))
		if err != nil {
			return err
		}
		if len(data) > MaxMessageBytes {
			return fmt.Errorf("remote message exceeds %d bytes", MaxMessageBytes)
		}
		return decode(bytes.TrimSpace(data))
	case "text/event-stream":
		return readSSE(resp.Body, func(event string, data []byte) error {
			if event != "message" {
				return nil
			}
			return decode(data)
		})
	default:
		return fmt.Errorf("unsupported content type %q", mediaType)
	}
}

// readSSE follows the WHATWG event stream format: lines end in CRLF, LF, or
// CR, and a leading byte order mark is ignored.
func readSSE(body io.Reader, onEvent func(event string, data []byte) error) error {
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64<<10), len("data: \n")+MaxMessageBytes)
	sc.Split(sseLineSplitter())
	var event string
	var data bytes.Buffer
	first := true
	for sc.Scan() {
		line := sc.Bytes()
		if first {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
			first = false
		}
		if len(line) == 0 {
			if data.Len() > 0 {
				if event == "" {
					event = "message"
				}
				if err := onEvent(event, bytes.Clone(data.Bytes())); err != nil {
					return err
				}
			}
			event = ""
			data.Reset()
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			event = string(value)
		case "data":
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			if data.Len()+len(value) > MaxMessageBytes {
				return fmt.Errorf("remote message exceeds %d bytes", MaxMessageBytes)
			}
			data.Write(value)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// sseLineSplitter ends a line at a CR without waiting for the next byte,
// because a server that ends lines with CR can pause after one. An LF right
// after a CR is skipped.
func sseLineSplitter() bufio.SplitFunc {
	afterCR := false
	return func(data []byte, atEOF bool) (int, []byte, error) {
		skip := 0
		if afterCR && len(data) > 0 && data[0] == '\n' {
			skip = 1
		}
		if i := bytes.IndexAny(data[skip:], "\r\n"); i >= 0 {
			afterCR = data[skip+i] == '\r'
			return skip + i + 1, data[skip : skip+i], nil
		}
		if atEOF && len(data) > skip {
			return len(data), data[skip:], nil
		}
		if skip > 0 {
			afterCR = false
		}
		return skip, nil, nil
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
