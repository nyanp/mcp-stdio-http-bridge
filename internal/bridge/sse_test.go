package bridge

import (
	"context"
	"crypto/x509"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

func TestLegacySSEEndpointTimeout(t *testing.T) {
	srv := mockmcp.NewLegacy(t)
	srv.SetEndpoint("")
	u, _ := url.Parse(srv.URL)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(mockmcp.CAPEM())
	s := newLegacySSE(u, NewHTTPClient(nil, pool), slog.New(slog.NewTextHandler(io.Discard, nil)), 50*time.Millisecond)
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
}
