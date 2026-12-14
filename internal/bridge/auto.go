package bridge

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Auto is an mcp.Connection that picks the transport as the MCP backwards
// compatibility rules describe. It posts the MCP client's initialize request
// as Streamable HTTP. If the server answers with a 4xx status other than 401
// or 403, it opens a legacy SSE stream at the same URL and sends initialize
// there instead. Any other answer keeps Streamable HTTP.
type Auto struct {
	url    *url.URL
	client *http.Client
	log    *slog.Logger
	remote *Remote

	decided chan struct{}
	closing chan struct{}

	mu        sync.Mutex
	conn      mcp.Connection
	init      jsonrpc.Message
	held      []jsonrpc.Message
	legacy    *LegacySSE
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

var _ mcp.Connection = (*Auto)(nil)

func NewAuto(u *url.URL, client *http.Client, log *slog.Logger) *Auto {
	a := &Auto{
		url:     u,
		client:  client,
		log:     log,
		remote:  NewRemote(u.String(), client, log),
		decided: make(chan struct{}),
		closing: make(chan struct{}),
	}
	a.remote.initStatus = a.initStatus
	return a
}

// Read waits until the transport is chosen and then reads from it.
func (a *Auto) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case <-a.decided:
	case <-a.closing:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return a.conn.Read(ctx)
}

// Write sends the first initialize request as Streamable HTTP and holds
// every later message until the transport is chosen.
func (a *Auto) Write(ctx context.Context, msg jsonrpc.Message) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.conn != nil:
		return a.conn.Write(ctx, msg)
	case a.closed:
		return net.ErrClosed
	case a.init != nil:
		a.held = append(a.held, msg)
		return nil
	}
	if req, ok := msg.(*jsonrpc.Request); !ok || req.Method != "initialize" {
		a.choose(a.remote, "streamable-http", "the first message is not initialize")
		return a.remote.Write(ctx, msg)
	}
	a.init = msg
	return a.remote.Write(ctx, msg)
}

func (a *Auto) initStatus(status int) (keep bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn != nil {
		return true
	}
	if !refusesStreamable(status) || a.closed {
		a.choose(a.remote, "streamable-http", "initialize was not refused")
		return true
	}
	a.legacy = NewLegacySSE(a.url, a.client, a.log)
	a.held = append([]jsonrpc.Message{a.init}, a.held...)
	a.choose(a.legacy, "sse", fmt.Sprintf("HTTP %d to a Streamable HTTP initialize", status))
	return false
}

func refusesStreamable(status int) bool {
	return status/100 == 4 && status != http.StatusUnauthorized && status != http.StatusForbidden
}

func (a *Auto) choose(conn mcp.Connection, name, reason string) {
	a.log.Info("transport selected", "transport", name, "reason", reason)
	a.conn = conn
	for _, msg := range a.held {
		conn.Write(context.Background(), msg)
	}
	a.held = nil
	close(a.decided)
}

// Close closes the transports it opened and returns the error that ended
// the chosen one, if there was one.
func (a *Auto) Close() error {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		a.mu.Unlock()
		close(a.closing)
		a.closeErr = a.remote.Close()
		a.mu.Lock()
		legacy := a.legacy
		a.mu.Unlock()
		if legacy != nil {
			a.closeErr = legacy.Close()
		}
	})
	return a.closeErr
}

func (a *Auto) SessionID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn == nil {
		return ""
	}
	return a.conn.SessionID()
}
