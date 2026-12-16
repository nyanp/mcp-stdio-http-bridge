package bridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// ClientOptions configure NewHTTPClient.
type ClientOptions struct {
	// Proxy returns the proxy to use for each request, or nil for a direct
	// connection.
	Proxy func(*http.Request) (*url.URL, error)
	// RootCAs are the certificate authorities the bridge trusts. nil selects
	// the operating system's trust store.
	RootCAs *x509.CertPool
	// Log receives a warning for each host whose certificate matched by its
	// common name, and for disabled verification.
	Log *slog.Logger
	// InsecureSkipTLSVerify accepts any server certificate, for a server
	// whose certificate cannot be fixed or trusted.
	InsecureSkipTLSVerify bool
	// TLSHandshakeTimeout bounds the TLS handshake. Zero selects 10s.
	TLSHandshakeTimeout time.Duration
}

// NewHTTPClient returns the client the bridge uses for the remote server and
// sign-in. It connects through the proxy that opts.Proxy returns for each
// request, or directly when it is nil. It bounds connection setup but not
// response time, because a tool call's SSE response stays open until the tool
// finishes. It refuses redirects so requests reach only the configured URL.
// Its errors from the proxy's CONNECT exchange and from TLS handshakes carry
// sentinels that classify matches.
func NewHTTPClient(opts ClientOptions) *http.Client {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.TLSHandshakeTimeout == 0 {
		opts.TLSHandshakeTimeout = 10 * time.Second
	}
	return &http.Client{
		Transport: &hostTransports{opts: opts, byHost: map[string]*tracedTransport{}},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not allowed")
		},
	}
}

// hostTransports gives each host its own transport, because verifyServer
// needs the host the bridge dialed and one shared tls.Config cannot name it:
// net/http fills ServerName in per connection, and the handshake leaves it
// out for an IP literal, so tls.ConnectionState.ServerName is then empty.
type hostTransports struct {
	opts ClientOptions

	mu     sync.Mutex
	byHost map[string]*tracedTransport
}

func (h *hostTransports) RoundTrip(req *http.Request) (*http.Response, error) {
	return h.forHost(req.URL.Hostname()).RoundTrip(req)
}

func (h *hostTransports) CloseIdleConnections() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, t := range h.byHost {
		t.CloseIdleConnections()
	}
}

func (h *hostTransports) forHost(host string) *tracedTransport {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.byHost[host]
	if !ok {
		t = newTransport(host, h.opts)
		h.byHost[host] = t
	}
	return t
}

func newTransport(host string, opts ClientOptions) *tracedTransport {
	// verifyServer does the verification that InsecureSkipVerify turns off,
	// so that a certificate without a subject alternative name can match its
	// common name.
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            opts.RootCAs,
		ServerName:         host,
		InsecureSkipVerify: true,
	}
	if !opts.InsecureSkipTLSVerify {
		cfg.VerifyConnection = verifyServer(host, opts.RootCAs, opts.Log)
	}
	return &tracedTransport{Transport: &http.Transport{
		Proxy:                  opts.Proxy,
		OnProxyConnectResponse: checkProxyConnect,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        cfg,
		TLSHandshakeTimeout:    opts.TLSHandshakeTimeout,
		IdleConnTimeout:        90 * time.Second,
		MaxIdleConnsPerHost:    8,
		ExpectContinueTimeout:  time.Second,
		ForceAttemptHTTP2:      true,
	}}
}

// verifyServer checks the certificate chain and then the host name, and
// returns the x509 error of whichever check failed so that classify can name
// it. A certificate with no subject alternative name matches its common name
// instead, which is what mcp-remote accepts through Node's
// tls.checkServerIdentity. It warns once per host when that happens.
func verifyServer(host string, roots *x509.CertPool, log *slog.Logger) func(tls.ConnectionState) error {
	var warn sync.Once
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}
		leaf := cs.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, cert := range cs.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return err
		}
		err := leaf.VerifyHostname(host)
		if err == nil || !matchesCommonName(leaf, host) {
			return err
		}
		warn.Do(func() {
			log.Warn("server certificate has no subject alternative name; matched its common name instead",
				"host", host, "common_name", leaf.Subject.CommonName)
		})
		return nil
	}
}

// matchesCommonName reports whether host matches the certificate's common
// name under the wildcard rules for a DNS name. Only a certificate that
// carries no DNS name can match this way, and never for an IP address,
// because that is all Node's tls.checkServerIdentity allows.
func matchesCommonName(leaf *x509.Certificate, host string) bool {
	if leaf.Subject.CommonName == "" || len(leaf.DNSNames) > 0 || net.ParseIP(host) != nil {
		return false
	}
	byCommonName := *leaf
	byCommonName.DNSNames = []string{leaf.Subject.CommonName}
	return byCommonName.VerifyHostname(host) == nil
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
