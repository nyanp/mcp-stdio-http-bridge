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
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const defaultEndpointTimeout = 30 * time.Second

// ErrUntrustedEndpoint reports an SSE endpoint event that names a URL the
// bridge will not post to: one that is not https, or not on the origin of the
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
		return nil, s.failErr
	case <-s.closing:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Write posts msg to the endpoint in the background and returns at once.
// Messages wait for the endpoint, and each POST starts after the one before
// it returns, so the server sees messages in the order the client sent them.
// After a failure Write drops msg, so that Read can return every error
// response before it reports the failure.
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
		if !s.await(s.endpointReady, s.closing) || prev != nil && !s.await(prev, s.ctx.Done()) {
			return
		}
		err := s.post(msg)
		if err == nil || s.ctx.Err() != nil {
			return
		}
		s.log.Warn("remote request failed", "msg", describe(msg), "err", err)
		if call != nil {
			s.answer(call.ID, nil, err)
		}
		if errors.Is(err, ErrSessionExpired) {
			s.fail(err)
		}
	}()
	return nil
}

// await waits for ch and reports whether it closed before stop or a
// failure. A message waiting for the POST before it does not stop when Close
// starts, because the server can answer a request on the event stream before
// its POST returns, and the MCP client may already have sent its last message.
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

// Close delivers pending notifications and responses, closes the event
// stream, and waits for every goroutine.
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
	return nil
}

// SessionID is empty: this transport has no session header.
func (s *LegacySSE) SessionID() string { return "" }

// fail answers every pending request with an error and makes Read return
// err. There is no way to resume a session of this transport.
func (s *LegacySSE) fail(err error) {
	s.failOnce.Do(func() {
		s.log.Error("remote connection failed", "err", err)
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

// answer delivers res, or an error built from err, for the pending request
// id. It drops the answer when id is not pending, so the MCP client gets
// exactly one response per request.
func (s *LegacySSE) answer(id jsonrpc.ID, res *jsonrpc.Response, err error) {
	s.mu.Lock()
	ok := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if !ok {
		s.log.Warn("dropped a response for no pending request", "id", id.Raw())
		return
	}
	if res == nil {
		res = errorResponse(id, err)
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

// resolveEndpoint resolves the data of an endpoint event against the event
// stream URL. The server is trusted only to choose a path and query on its
// own origin.
func (s *LegacySSE) resolveEndpoint(data string) (*url.URL, error) {
	ref, err := url.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedEndpoint, err)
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

// asciiLower lowercases only ASCII letters. Unicode case mapping would let
// "İ.example" match "i.example", which resolves to a different host.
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
		s.answer(res.ID, nil, errors.New("remote response has neither result nor error"))
		return
	}
	s.answer(res.ID, res, nil)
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
