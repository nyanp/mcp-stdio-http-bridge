package bridge

import (
	"bytes"
	"context"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

func TestTLSHandshakeTimeoutIsClassified(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	silent := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			silent <- c
		}
	}()
	t.Cleanup(func() {
		l.Close()
		select {
		case c := <-silent:
			c.Close()
		default:
		}
	})

	client := NewHTTPClient(nil, nil)
	client.Transport.(*tracedTransport).TLSHandshakeTimeout = 100 * time.Millisecond
	if got := failureClass(t, client, "https://"+l.Addr().String()+"/mcp"); got != "tls_handshake" {
		t.Errorf("class = %q, want tls_handshake", got)
	}
}

func TestHTTPSProxyClosedDuringConnectIsClassified(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			c.Close()
		}
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())

	if got := failureClass(t, NewHTTPClient(http.ProxyURL(proxyURL), roots), "https://mcp.test/mcp"); got != "proxy" {
		t.Errorf("class = %q, want proxy", got)
	}
}

var logClass = regexp.MustCompile(`\bclass=(\S+)`)

func failureClass(t *testing.T, client *http.Client, serverURL string) string {
	t.Helper()
	var logs bytes.Buffer
	r := NewRemote(serverURL, client, slog.New(slog.NewTextHandler(&logs, nil)))
	ctx := context.Background()
	id, err := jsonrpc.MakeID(float64(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Write(ctx, &jsonrpc.Request{ID: id, Method: "ping"}); err != nil {
		t.Fatal(err)
	}
	msg, err := r.Read(ctx)
	if res, ok := msg.(*jsonrpc.Response); err != nil || !ok || res.Error == nil {
		t.Fatalf("Read = %v, %v; want an error response", msg, err)
	}
	r.Close()
	m := logClass.FindStringSubmatch(logs.String())
	if m == nil {
		t.Logf("log:\n%s", logs.String())
		return ""
	}
	return m[1]
}
