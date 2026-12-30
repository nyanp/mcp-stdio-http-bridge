package bridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockoauth"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/oauth"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/tokenstore"
)

func TestLegacySSEEndpointTimeout(t *testing.T) {
	for name, setup := range map[string]func(*mockmcp.Server){
		"no endpoint event": func(srv *mockmcp.Server) { srv.SetEndpoint("") },
		"no answer to the GET": func(srv *mockmcp.Server) {
			srv.Wrap(func(http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					select {
					case <-r.Context().Done():
					case <-srv.Done():
					}
				})
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := mockmcp.NewLegacy(t)
			setup(srv)
			u, _ := url.Parse(srv.URL)
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(mockmcp.CAPEM())
			s := newLegacySSE(u, WithCookies(NewHTTPClient(ClientOptions{RootCAs: pool}), u, nil), slog.New(slog.NewTextHandler(io.Discard, nil)), 50*time.Millisecond)
			defer s.Close()

			id, _ := jsonrpc.MakeID(float64(0))
			if err := s.Write(context.Background(), &jsonrpc.Request{ID: id, Method: "initialize"}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			msg, err := s.Read(ctx)
			res, ok := msg.(*jsonrpc.Response)
			if err != nil || !ok || res.ID != id || res.Error == nil || !strings.Contains(res.Error.Error(), "no SSE endpoint event") {
				t.Fatalf("Read = %v, %v, want an endpoint timeout error for initialize", msg, err)
			}
			if _, err := s.Read(ctx); err == nil || !strings.Contains(err.Error(), "no SSE endpoint event") {
				t.Errorf("second Read error = %v, want the endpoint timeout", err)
			}
		})
	}
}

func TestLegacySSEEndpointTimeoutExcludesSignIn(t *testing.T) {
	const timeout = 300 * time.Millisecond
	srv := mockmcp.NewLegacy(t)
	as := mockoauth.New(t, srv.URL)
	srv.Wrap(as.Protect)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(mockmcp.CAPEM())
	base := NewHTTPClient(ClientOptions{RootCAs: pool})
	browser := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	var signingIn sync.WaitGroup
	t.Cleanup(signingIn.Wait)
	session := oauth.NewSession(base, oauth.Options{
		ServerURL: srv.URL,
		Store:     tokenstore.New(t.TempDir()),
		OpenBrowser: func(authURL string) error {
			signingIn.Go(func() {
				time.Sleep(3 * timeout)
				if resp, err := browser.Get(authURL); err == nil {
					resp.Body.Close()
				}
			})
			return nil
		},
		AuthTimeout: time.Minute,
		OnFatal:     func(error) {},
		Log:         slog.New(slog.DiscardHandler),
	})
	u, _ := url.Parse(srv.URL)
	s := newLegacySSE(u, oauth.NewClient(WithCookies(base, u, nil), session), slog.New(slog.DiscardHandler), timeout)
	defer s.Close()

	id, _ := jsonrpc.MakeID(float64(0))
	if err := s.Write(context.Background(), &jsonrpc.Request{ID: id, Method: "initialize"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	msg, err := s.Read(ctx)
	if res, ok := msg.(*jsonrpc.Response); err != nil || !ok || res.Error != nil {
		t.Fatalf("Read = %v, %v; want the initialize result after a sign-in longer than the endpoint timeout", msg, err)
	}
}

func TestLegacySSEEndpointOrigin(t *testing.T) {
	base, _ := url.Parse("https://i.example/mcp")
	s := &LegacySSE{url: base}
	for endpoint, ok := range map[string]bool{
		"/messages?sessionId=1":           true,
		"https://I.EXAMPLE:443/messages":  true,
		"https://İ.example/messages":      false,
		"https://i.example:8443/messages": false,
		"http://i.example/messages":       false,
		"//other.example/messages":        false,
		"https://user@i.example/messages": false,
		"%zz":                             false,
	} {
		_, err := s.resolveEndpoint(endpoint)
		if ok != (err == nil) || err != nil && !errors.Is(err, ErrUntrustedEndpoint) {
			t.Errorf("resolveEndpoint(%q) = %v, want ok=%v", endpoint, err, ok)
		}
	}
}

func TestReadSSEAcceptsMessageAtTheCap(t *testing.T) {
	payload := strings.Repeat("x", MaxMessageBytes)
	var got int
	err := readSSE(strings.NewReader("data: "+payload+"\n\n"), func(_ string, data []byte) error {
		got = len(data)
		return nil
	})
	if got != MaxMessageBytes || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("delivered %d bytes, err %v; want %d bytes and the end of the stream", got, err, MaxMessageBytes)
	}
}

func TestLegacySSEFailureAnswersEveryPendingRequest(t *testing.T) {
	const n = 100
	srv := mockmcp.NewLegacy(t)
	started := make(chan struct{}, n)
	srv.Handle("tools/call", func(e *mockmcp.Exchange) {
		e.Stream()
		started <- struct{}{}
		e.Wait(nil)
	})
	u, _ := url.Parse(srv.URL)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(mockmcp.CAPEM())
	s := NewLegacySSE(u, WithCookies(NewHTTPClient(ClientOptions{RootCAs: pool}), u, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for i := range n {
		id, _ := jsonrpc.MakeID(float64(i))
		if err := s.Write(ctx, &jsonrpc.Request{ID: id, Method: "tools/call"}); err != nil {
			t.Fatal(err)
		}
	}
	var stream *mockmcp.Stream
	select {
	case stream = <-srv.Streams:
	case <-ctx.Done():
		t.Fatal("no event stream")
	}
	for range n {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("calls did not start")
		}
	}
	stream.Drop()
	answered := 0
	for {
		msg, err := s.Read(ctx)
		if err != nil {
			if answered != n || !strings.Contains(err.Error(), "SSE stream ended") {
				t.Errorf("Read ended with %v after %d of %d error responses", err, answered, n)
			}
			return
		}
		if res, ok := msg.(*jsonrpc.Response); !ok || res.Error == nil {
			t.Fatalf("Read = %v, want an error response", msg)
		}
		answered++
		if answered == 1 {
			if err := s.Write(ctx, &jsonrpc.Request{Method: "notifications/roots/list_changed"}); err != nil {
				t.Fatalf("Write after the failure started = %v, want nil", err)
			}
		}
	}
}
