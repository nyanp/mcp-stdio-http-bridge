package bridge

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, permitted ...string) testCA {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		PermittedDNSDomains:   permitted,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key))
	return testCA{must(x509.ParseCertificate(der)), key}
}

func (ca testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

func (ca testCA) issue(t *testing.T, cn string, dnsNames []string, ips ...net.IP) tls.Certificate {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: must(x509.ParseCertificate(der))}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestVerifyServer(t *testing.T) {
	ca := newTestCA(t)
	constrained := newTestCA(t, "allowed.test")
	other := newTestCA(t)
	loopback := net.ParseIP("127.0.0.1")
	tests := []struct {
		name       string
		ca         testCA
		cert       tls.Certificate
		serverName string
		proxyHost  string
		want       error // nil, x509.HostnameError, or x509.UnknownAuthorityError
		warns      bool
	}{
		{"SAN matches", ca, ca.issue(t, "x", []string{"localhost"}), "localhost", "", nil, false},
		{"no SAN, CN matches", ca, ca.issue(t, "localhost", nil), "localhost", "", nil, true},
		{"no DNS SAN, CN matches", ca, ca.issue(t, "localhost", nil, loopback), "localhost", "", nil, true},
		{"no SAN, CN differs", ca, ca.issue(t, "other.test", nil), "localhost", "", x509.HostnameError{}, false},
		{"SAN differs, CN matches", ca, ca.issue(t, "localhost", []string{"other.test"}), "localhost", "", x509.HostnameError{}, false},
		{"CN wildcard over two labels", ca, ca.issue(t, "*.test", nil), "foo.test", "", x509.HostnameError{}, false},
		{"CN partial wildcard", ca, ca.issue(t, "f*.a.test", nil), "foo.a.test", "", x509.HostnameError{}, false},
		{"CN wildcard", ca, ca.issue(t, "*.a.test", nil), "foo.a.test", "", nil, true},
		{"CN outside name constraints", constrained, constrained.issue(t, "outside.test", nil), "outside.test", "", x509.HostnameError{}, false},
		{"CN inside name constraints", constrained, constrained.issue(t, "a.allowed.test", nil), "a.allowed.test", "", x509.HostnameError{}, false},
		{"untrusted, no SAN, CN matches", other, ca.issue(t, "localhost", nil), "localhost", "", x509.UnknownAuthorityError{}, false},
		{"untrusted, no SAN, CN differs", other, ca.issue(t, "other.test", nil), "localhost", "", x509.UnknownAuthorityError{}, false},
		{"proxy IP matches IP SAN", ca, ca.issue(t, "x", nil, loopback), "", "127.0.0.1", nil, false},
		{"proxy IP never matches CN", ca, ca.issue(t, "127.0.0.1", nil), "", "127.0.0.1", x509.HostnameError{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			var proxyHost atomic.Pointer[string]
			if tt.proxyHost != "" {
				proxyHost.Store(&tt.proxyHost)
			}
			verify := verifyServer(&proxyHost, tt.ca.pool(), slog.New(slog.NewTextHandler(&logs, nil)))
			cs := tls.ConnectionState{ServerName: tt.serverName, PeerCertificates: []*x509.Certificate{tt.cert.Leaf}}
			for range 2 {
				err := verify(cs)
				switch tt.want.(type) {
				case nil:
					if err != nil {
						t.Fatalf("verify = %v, want nil", err)
					}
				case x509.HostnameError:
					if !errors.As(err, new(x509.HostnameError)) {
						t.Fatalf("verify = %v, want a HostnameError", err)
					}
				case x509.UnknownAuthorityError:
					if !errors.As(err, new(x509.UnknownAuthorityError)) {
						t.Fatalf("verify = %v, want an UnknownAuthorityError", err)
					}
				}
			}
			if n := strings.Count(logs.String(), "matched its common name"); n != map[bool]int{true: 1}[tt.warns] {
				t.Errorf("common name warnings = %d, want %v once:\n%s", n, tt.warns, logs.String())
			}
		})
	}
}

func TestVerifyServerWithoutHost(t *testing.T) {
	ca := newTestCA(t)
	verify := verifyServer(new(atomic.Pointer[string]), ca.pool(), slog.New(slog.DiscardHandler))
	cert := ca.issue(t, "x", nil, net.ParseIP("127.0.0.1"))
	if err := verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}}); err == nil {
		t.Fatal("verify with no server name and no proxy host = nil, want an error")
	}
}

// TestHTTPSProxyCertificateNamesTheProxy checks both handshakes of a request
// to a named host through an HTTPS proxy named by an IP address: the proxy's
// certificate must name the proxy, and the server's must name the server.
func TestHTTPSProxyCertificateNamesTheProxy(t *testing.T) {
	ca := newTestCA(t)
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "x", []string{"localhost"})}}
	target.StartTLS()
	t.Cleanup(target.Close)

	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		up, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			up.Close()
			return
		}
		go func() { io.Copy(up, buf); up.Close() }()
		io.Copy(conn, up)
		conn.Close()
	}))
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "x", nil, net.ParseIP("127.0.0.1"))}}
	proxy.StartTLS()
	t.Cleanup(proxy.Close)

	proxyURL := must(url.Parse(proxy.URL))
	client := NewHTTPClient(ClientOptions{
		RootCAs: ca.pool(),
		Proxy:   func(*http.Request) (*url.URL, error) { return proxyURL, nil },
	})
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	resp, err := client.Get("https://localhost:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Errorf("body = %q, want ok", body)
	}
}
