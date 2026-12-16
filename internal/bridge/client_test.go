package bridge

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHTTPClientNegotiatesHTTP2 guards the per-host tls.Config: one that
// carries its own ALPN protocols, or that the transport does not own, drops
// the connection back to HTTP/1.1.
func TestHTTPClientNegotiatesHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	client := NewHTTPClient(ClientOptions{RootCAs: roots})
	for _, name := range []string{"first", "reused"} {
		t.Run(name, func(t *testing.T) {
			resp, err := client.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.Proto != "HTTP/2.0" {
				t.Errorf("Proto = %q, want HTTP/2.0", resp.Proto)
			}
		})
	}
}
