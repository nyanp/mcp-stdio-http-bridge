package bridge

import (
	"bytes"
	"context"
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
	"sync"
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
		name  string
		ca    testCA
		cert  tls.Certificate
		host  string
		want  error // nil, x509.HostnameError, or x509.UnknownAuthorityError
		warns bool
	}{
		{"SAN matches", ca, ca.issue(t, "x", []string{"localhost"}), "localhost", nil, false},
		{"SAN matches with a trailing dot", ca, ca.issue(t, "x", []string{"service.example."}), "service.example.", nil, false},
		{"no SAN, CN matches", ca, ca.issue(t, "localhost", nil), "localhost", nil, true},
		{"no DNS SAN, CN matches", ca, ca.issue(t, "localhost", nil, loopback), "localhost", nil, true},
		{"no SAN, CN differs", ca, ca.issue(t, "other.test", nil), "localhost", x509.HostnameError{}, false},
		{"SAN differs, CN matches", ca, ca.issue(t, "localhost", []string{"other.test"}), "localhost", x509.HostnameError{}, false},
		{"CN wildcard over two labels", ca, ca.issue(t, "*.test", nil), "foo.test", x509.HostnameError{}, false},
		{"CN partial wildcard", ca, ca.issue(t, "f*.a.test", nil), "foo.a.test", x509.HostnameError{}, false},
		{"CN wildcard", ca, ca.issue(t, "*.a.test", nil), "foo.a.test", nil, true},
		{"CN outside name constraints", constrained, constrained.issue(t, "outside.test", nil), "outside.test", x509.HostnameError{}, false},
		{"CN inside name constraints", constrained, constrained.issue(t, "a.allowed.test", nil), "a.allowed.test", x509.HostnameError{}, false},
		{"untrusted, no SAN, CN matches", other, ca.issue(t, "localhost", nil), "localhost", x509.UnknownAuthorityError{}, false},
		{"untrusted, no SAN, CN differs", other, ca.issue(t, "other.test", nil), "localhost", x509.UnknownAuthorityError{}, false},
		{"IP never matches CN", ca, ca.issue(t, "127.0.0.1", nil), "127.0.0.1", x509.HostnameError{}, false},
		{"IP with a trailing dot never matches CN", ca, ca.issue(t, "*.0.0.1", nil), "127.0.0.1.", x509.HostnameError{}, false},
		{"empty name", ca, ca.issue(t, "x", nil, loopback), ".", x509.HostnameError{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			verify := verifyServer(tt.host, tt.ca.pool(), slog.New(slog.NewTextHandler(&logs, nil)), new(sync.Map))
			cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{tt.cert.Leaf}}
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

// TestHTTPSProxyCertificateNamesTheProxy checks both handshakes of a request
// to a named host through an HTTPS proxy named by an IP address: the proxy's
// certificate must name the proxy, and the server's must name the server.
func TestHTTPSProxyCertificateNamesTheProxy(t *testing.T) {
	ca := newTestCA(t)
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "x", []string{"localhost"})}}
	target.StartTLS()
	t.Cleanup(target.Close)

	proxy := connectProxy(t, ca.issue(t, "x", nil, net.ParseIP("127.0.0.1")), target.Listener.Addr().String())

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

func TestIsIPLiteral(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "fe80::1%eth0": true, "127.0.0.1.": true,
		"localhost": false, "example.com": false, "": false,
	} {
		if got := isIPLiteral(host); got != want {
			t.Errorf("isIPLiteral(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestProxyRouteChangeFails covers a route that changes after the first
// handshake named its proxy: verifyServer would check a later proxy's
// certificate against the first proxy's address.
func TestProxyRouteChangeFails(t *testing.T) {
	proxies := []*url.URL{{Scheme: "https", Host: "127.0.0.1:1"}, {Scheme: "https", Host: "127.0.0.2:1"}}
	var calls atomic.Int32
	client := NewHTTPClient(ClientOptions{
		Proxy: func(*http.Request) (*url.URL, error) { return proxies[calls.Add(1)-1], nil },
	})
	if _, err := client.Get("https://localhost:1/"); err == nil || strings.Contains(err.Error(), "changed") {
		t.Errorf("request 1: err = %v, want a connection error", err)
	}
	if _, err := client.Get("https://localhost:1/"); err == nil || !strings.Contains(err.Error(), "the proxy for this host changed") {
		t.Errorf("request 2: err = %v, want the route change error", err)
	}
}

// TestEachPortKeepsItsOwnProxy covers PAC routes that differ by port: each
// host and port must keep the proxy identity of its own route.
func TestEachPortKeepsItsOwnProxy(t *testing.T) {
	client := NewHTTPClient(ClientOptions{
		Proxy: func(req *http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "https", Host: "127.0.0." + req.URL.Port() + ":1"}, nil
		},
	})
	for _, target := range []string{"https://localhost:1/", "https://localhost:2/", "https://localhost:1/"} {
		if _, err := client.Get(target); err == nil || strings.Contains(err.Error(), "changed") {
			t.Errorf("GET %s: err = %v, want a connection error", target, err)
		}
	}
}

// TestNonASCIIHostGetsStandardVerification covers a host that Go maps to an
// IP address only after the bridge has chosen how to verify it. Through an
// HTTPS proxy, the server's certificate must still name the server.
func TestNonASCIIHostGetsStandardVerification(t *testing.T) {
	ca := newTestCA(t)
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "x", nil, net.ParseIP("127.0.0.1"))}}
	target.StartTLS()
	t.Cleanup(target.Close)
	proxy := connectProxy(t, ca.issue(t, "x", nil, net.ParseIP("127.0.0.1")), target.Listener.Addr().String())

	proxyURL := must(url.Parse(proxy.URL))
	client := NewHTTPClient(ClientOptions{
		RootCAs: ca.pool(),
		Proxy:   func(*http.Request) (*url.URL, error) { return proxyURL, nil },
	})
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	// Full-width digits that Go maps to 127.0.0.2. The certificate names
	// only 127.0.0.1, the proxy's address.
	_, err := client.Get("https://\uff11\uff12\uff17.\uff10.\uff10.\uff12:" + port + "/")
	if !errors.As(err, new(x509.HostnameError)) {
		t.Fatalf("err = %v, want a HostnameError", err)
	}
}

func TestCommonNameWarningIsOncePerHostAcrossPorts(t *testing.T) {
	ca := newTestCA(t)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	h := &hostTransports{opts: ClientOptions{RootCAs: ca.pool(), Log: log}, byHost: map[string]*tracedTransport{}}
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{ca.issue(t, "localhost", nil).Leaf}}
	for _, hostPort := range []string{"localhost:1", "localhost:2"} {
		if err := h.forHost(hostPort, "localhost").Transport.TLSClientConfig.VerifyConnection(cs); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), "matched its common name"); n != 1 {
		t.Errorf("warnings = %d, want 1:\n%s", n, logs.String())
	}
}

// connectProxy starts an HTTPS proxy with cert that connects every CONNECT
// to targetAddr.
func connectProxy(t *testing.T, cert tls.Certificate, targetAddr string) *httptest.Server {
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		up, err := net.Dial("tcp", targetAddr)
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
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	proxy.StartTLS()
	t.Cleanup(proxy.Close)
	return proxy
}

// TestInsecureSkipTLSVerifyStillVerifiesTheProxy covers the setting's scope:
// it accepts any server certificate, but an HTTPS proxy must still prove it
// is the proxy.
func TestInsecureSkipTLSVerifyStillVerifiesTheProxy(t *testing.T) {
	ca := newTestCA(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(target.Close)
	proxy := connectProxy(t, newTestCA(t).issue(t, "x", nil, net.ParseIP("127.0.0.1")), target.Listener.Addr().String())
	proxyURL := must(url.Parse(proxy.URL))
	client := NewHTTPClient(ClientOptions{
		RootCAs:               ca.pool(),
		InsecureSkipTLSVerify: true,
		Proxy:                 func(*http.Request) (*url.URL, error) { return proxyURL, nil },
	})
	_, err := client.Get("https://localhost:1/")
	if !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Fatalf("err = %v, want an UnknownAuthorityError from the proxy", err)
	}
}

func TestHTTPSProxyKeepsItsCredentials(t *testing.T) {
	d := &dialer{next: func(*http.Request) (*url.URL, error) {
		return url.Parse("https://user:pa%20ss@proxy.test")
	}}
	u, err := d.proxy(httptest.NewRequest(http.MethodGet, "https://localhost/", nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := u.String(), "http://user:pa%20ss@proxy.test:443"; got != want {
		t.Errorf("proxy = %s, want %s", got, want)
	}
}

// TestHTTPSProxyHandshakeUsesTheDialedName covers a proxy named in Unicode:
// its certificate names the ASCII form that net/http dials.
func TestHTTPSProxyHandshakeUsesTheDialedName(t *testing.T) {
	ca := newTestCA(t)
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "x", []string{"xn--bcher-kva.test"})}})
		tc.Handshake()
		tc.Close()
	}()
	d := &dialer{
		next:    func(*http.Request) (*url.URL, error) { return url.Parse("https://b\u00fccher.test") },
		roots:   ca.pool(),
		timeout: 5 * time.Second,
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	}
	if _, err := d.proxy(httptest.NewRequest(http.MethodGet, "https://localhost/", nil)); err != nil {
		t.Fatal(err)
	}
	conn, err := d.dialContext(context.Background(), "tcp", "xn--bcher-kva.test:443")
	if err != nil {
		t.Fatalf("handshake with the proxy: %v", err)
	}
	conn.Close()
}
