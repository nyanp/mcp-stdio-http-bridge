package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// defaultEndpointTimeout bounds each wait for the server while the event
// stream opens, and the wait from the stream's response to its endpoint event.
const defaultEndpointTimeout = 30 * time.Second

// ErrUntrustedEndpoint reports an SSE endpoint event that names a URL the
// bridge will not post to: one with user info or off the origin of the
// configured URL.
var ErrUntrustedEndpoint = errors.New("untrusted SSE endpoint")

// LegacySSE is an mcp.Connection to a server that speaks the HTTP+SSE
// transport of MCP 2024-11-05. It keeps one GET event stream open. The first
// "endpoint" event on that stream names the URL for POSTs, and every message
// from the server arrives on the stream as a "message" event.
type LegacySSE struct {
	url             *url.URL
	client          *http.Client
	log             *slog.Logger
	endpointTimeout time.Duration

	ctx           context.Context
	cancel        context.CancelFunc
	closing       chan struct{}
	incoming      chan jsonrpc.Message
	endpointReady chan struct{}
	endpoint      *url.URL

	goroutines sync.WaitGroup
	unaccepted sync.WaitGroup

	mu       sync.Mutex
	started  bool
	lastPost chan struct{}
	pending  map[jsonrpc.ID]bool
	closed   bool
	failErr  error

	failOnce  sync.Once
	failed    chan struct{}
	closeOnce sync.Once
}

var _ mcp.Connection = (*LegacySSE)(nil)

// NewLegacySSE returns a connection that opens the event stream at u on the
// first Write. The connection keeps the cookies the server sets, so a load
// balancer that pins the session by cookie sends the POSTs to the node that
// holds the stream.
func NewLegacySSE(u *url.URL, client *http.Client, log *slog.Logger) *LegacySSE {
	return newLegacySSE(u, client, log, defaultEndpointTimeout)
}

func newLegacySSE(u *url.URL, client *http.Client, log *slog.Logger, endpointTimeout time.Duration) *LegacySSE {
	c := *client
	if c.Jar == nil {
		c.Jar, _ = cookiejar.New(nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &LegacySSE{
		url:             u,
		client:          &c,
		log:             log,
		endpointTimeout: endpointTimeout,
		ctx:             ctx,
		cancel:          cancel,
		closing:         make(chan struct{}),
		incoming:        make(chan jsonrpc.Message, 64),
		endpointReady:   make(chan struct{}),
		pending:         map[jsonrpc.ID]bool{},
		failed:          make(chan struct{}),
	}
}

// Read returns the next message from the remote server. Messages that
// arrived before a failure are returned before the failure.
func (s *LegacySSE) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case msg := <-s.incoming:
		return msg, nil
	default:
	}
	select {
	case msg := <-s.incoming:
		return msg, nil
	case <-s.failed:
		select {
		case msg := <-s.incoming:
			return msg, nil
		default:
			return nil, s.failErr
		}
	case <-s.closing:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Write posts msg to the endpoint in the background and returns at once.
// Messages wait for the endpoint, and each POST starts after the one before
// it returns, so the server sees messages in the order the client sent them.
// After a failure Write drops msg and returns nil.
func (s *LegacySSE) Write(_ context.Context, msg jsonrpc.Message) error {
	call, _ := msg.(*jsonrpc.Request)
	if call != nil && !call.IsCall() {
		call = nil
	}
	s.mu.Lock()
	switch {
	case s.failErr != nil:
		s.mu.Unlock()
		return nil
	case s.closed:
		s.mu.Unlock()
		return net.ErrClosed
	}
	if !s.started {
		s.started = true
		s.goroutines.Add(1)
		go s.run()
	}
	prev := s.lastPost
	posted := make(chan struct{})
	s.lastPost = posted
	if call != nil {
		s.pending[call.ID] = true
	} else {
		s.unaccepted.Add(1)
	}
	s.goroutines.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.goroutines.Done()
		if call == nil {
			defer s.unaccepted.Done()
		}
		defer close(posted)
		// Both waits outlast Close until the grace period ends: a message
		// written before Close is still delivered, and a server can answer on
		// the stream before the earlier POST returns.
		if !s.await(s.endpointReady, s.ctx.Done()) || prev != nil && !s.await(prev, s.ctx.Done()) {
			return
		}
		err := s.post(msg)
		if err == nil || s.ctx.Err() != nil {
			return
		}
		s.log.Warn("remote request failed", "msg", describe(msg), "err", err, classAttr(err))
		if call != nil {
			s.answer(errorResponse(call.ID, err))
		}
		if fatal(err) {
			s.fail(err)
		}
	}()
	return nil
}

func (s *LegacySSE) await(ch, stop <-chan struct{}) bool {
	if isClosed(ch) {
		return true
	}
	select {
	case <-ch:
		return true
	case <-stop:
	case <-s.failed:
	}
	return false
}

// Close posts pending notifications and responses for up to closeGrace,
// closes the event stream, and waits for every goroutine. It returns the
// error that ended the connection, if there was one, including one that
// happened while Close posted pending messages.
func (s *LegacySSE) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.closing)
		waitGrace(&s.unaccepted, s.cancel, s.log)
		s.cancel()
		s.goroutines.Wait()
		s.client.CloseIdleConnections()
	})
	if isClosed(s.failed) {
		return s.failErr
	}
	return nil
}

// SessionID is empty: this transport has no session header.
func (s *LegacySSE) SessionID() string { return "" }

func (s *LegacySSE) fail(err error) {
	s.failOnce.Do(func() {
		s.log.Error("remote connection failed", "err", err, classAttr(err))
		s.mu.Lock()
		s.failErr = err
		pending := s.pending
		s.pending = nil
		s.mu.Unlock()
		for id := range pending {
			s.deliver(errorResponse(id, err))
		}
		close(s.failed)
	})
}

func (s *LegacySSE) deliver(msg jsonrpc.Message) {
	select {
	case s.incoming <- msg:
	case <-s.ctx.Done():
	}
}

func (s *LegacySSE) answer(res *jsonrpc.Response) {
	s.mu.Lock()
	ok := s.pending[res.ID]
	delete(s.pending, res.ID)
	s.mu.Unlock()
	if !ok {
		s.log.Warn("dropped a response for no pending request", "id", res.ID.Raw())
		return
	}
	s.deliver(res)
}

func errorResponse(id jsonrpc.ID, err error) *jsonrpc.Response {
	return &jsonrpc.Response{ID: id, Error: &jsonrpc.Error{
		Code:    jsonrpc.CodeInternalError,
		Message: "mcp-bridge: remote request failed: " + err.Error(),
	}}
}

func (s *LegacySSE) run() {
	defer s.goroutines.Done()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	timer := time.AfterFunc(s.endpointTimeout, func() {
		s.fail(fmt.Errorf("no SSE endpoint event within %v", s.endpointTimeout))
		cancel()
	})
	// The timer runs while a request waits for its response, and not while
	// the user signs in between the GET and its replay.
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { timer.Reset(s.endpointTimeout) },
		GotFirstResponseByte: func() { timer.Stop() },
	})
	err := s.stream(ctx, timer)
	timer.Stop()
	if s.ctx.Err() != nil {
		return
	}
	s.fail(fmt.Errorf("SSE stream ended: %w", err))
}

func (s *LegacySSE) stream(ctx context.Context, timer *time.Timer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mediaType != "text/event-stream" {
		return fmt.Errorf("unsupported content type %q", mediaType)
	}
	timer.Reset(s.endpointTimeout)
	return readSSE(resp.Body, func(event string, data []byte) error {
		switch event {
		case "endpoint":
			if isClosed(s.endpointReady) {
				s.log.Warn("ignored a second SSE endpoint event")
				return nil
			}
			u, err := s.resolveEndpoint(string(data))
			if err != nil {
				return err
			}
			timer.Stop()
			s.endpoint = u
			close(s.endpointReady)
			s.log.Info("remote SSE endpoint received")
		case "message":
			s.receive(data)
		}
		return nil
	})
}

func (s *LegacySSE) resolveEndpoint(data string) (*url.URL, error) {
	ref, err := url.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedEndpoint, errors.Unwrap(err)) // the *url.Error quotes data
	}
	u := s.url.ResolveReference(ref)
	switch {
	case u.User != nil:
		return nil, fmt.Errorf("%w: user info is not allowed", ErrUntrustedEndpoint)
	case origin(u) != origin(s.url):
		return nil, fmt.Errorf("%w: origin %s differs from %s", ErrUntrustedEndpoint, origin(u), origin(s.url))
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u.Scheme + "://" + net.JoinHostPort(asciiLower(u.Hostname()), port)
}

// asciiLower exists because strings.ToLower maps "İ.example" to
// "i.example", a different host.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func (s *LegacySSE) receive(data []byte) {
	msg, err := jsonrpc.DecodeMessage(data)
	if err != nil {
		s.log.Warn("dropped an undecodable remote message", "err", err)
		return
	}
	res, ok := msg.(*jsonrpc.Response)
	if !ok {
		s.deliver(msg)
		return
	}
	if res.Result == nil && res.Error == nil {
		s.answer(errorResponse(res.ID, errors.New("remote response has neither result nor error")))
		return
	}
	s.answer(res)
}

func (s *LegacySSE) post(msg jsonrpc.Message) error {
	body, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, s.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if ue, ok := err.(*url.Error); ok {
		// The endpoint's query can hold a session credential.
		ue.URL, _, _ = strings.Cut(ue.URL, "?")
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrSessionExpired
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorExcerpt))
	return fmt.Errorf("HTTP %s: %q", resp.Status, bytes.TrimSpace(data))
}
