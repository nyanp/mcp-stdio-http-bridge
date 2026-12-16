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
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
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

// hostTransports gives each host and port its own transport, as
// proxy.PerHost gives each its own route, so that verifyServer knows the
// host it verifies.
type hostTransports struct {
	opts   ClientOptions
	warned sync.Map

	mu     sync.Mutex
	byHost map[string]*tracedTransport
}

func (h *hostTransports) RoundTrip(req *http.Request) (*http.Response, error) {
	return h.forHost(req.URL.Host, req.URL.Hostname()).RoundTrip(req)
}

func (h *hostTransports) CloseIdleConnections() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, t := range h.byHost {
		t.CloseIdleConnections()
	}
}

func (h *hostTransports) forHost(hostPort, host string) *tracedTransport {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.byHost[hostPort]
	if !ok {
		t = newTransport(host, h.opts, &h.warned)
		h.byHost[hostPort] = t
	}
	return t
}

// newTransport returns the transport for host. The transport's TLS settings
// serve only the server's handshake: dialer makes any HTTPS proxy's
// handshake itself, with standard verification. A host named by an IP
// address gets Go's standard verification, because a common name never
// matches an IP address, and so does a host that is not ASCII, because Go
// maps it to another name before it dials.
func newTransport(host string, opts ClientOptions, warned *sync.Map) *tracedTransport {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: opts.RootCAs}
	switch {
	case opts.InsecureSkipTLSVerify:
		cfg.InsecureSkipVerify = true
	case !isIPLiteral(host) && isASCII(host):
		// verifyServer does the verification that InsecureSkipVerify turns
		// off.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = verifyServer(host, opts.RootCAs, opts.Log, warned)
	}
	d := &dialer{
		next:    opts.Proxy,
		dial:    (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		roots:   opts.RootCAs,
		timeout: opts.TLSHandshakeTimeout,
	}
	return &tracedTransport{Transport: &http.Transport{
		Proxy:                  d.proxy,
		OnProxyConnectResponse: checkProxyConnect,
		DialContext:            d.dialContext,
		TLSClientConfig:        cfg,
		TLSHandshakeTimeout:    opts.TLSHandshakeTimeout,
		IdleConnTimeout:        90 * time.Second,
		MaxIdleConnsPerHost:    8,
		ExpectContinueTimeout:  time.Second,
		ForceAttemptHTTP2:      true,
	}}
}

// dialer keeps one transport's proxy route, which must not change, and
// presents an HTTPS proxy to net/http as an HTTP proxy whose connection it
// has already secured, so that the transport's TLS settings never meet the
// proxy.
type dialer struct {
	next    func(*http.Request) (*url.URL, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	roots   *x509.CertPool
	timeout time.Duration

	route atomic.Pointer[url.URL]
}

func (d *dialer) proxy(req *http.Request) (*url.URL, error) {
	if d.next == nil {
		return nil, nil
	}
	u, err := d.next(req)
	if err != nil || u == nil {
		return u, err
	}
	if !d.route.CompareAndSwap(nil, u) && d.route.Load().String() != u.String() {
		return nil, fmt.Errorf("%w: the proxy for this host changed; restart the bridge", errProxyConnect)
	}
	if u.Scheme != "https" {
		return u, nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return &url.URL{Scheme: "http", User: u.User, Host: net.JoinHostPort(u.Hostname(), port)}, nil
}

func (d *dialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.dial(ctx, network, addr)
	u := d.route.Load()
	if err != nil || u == nil || u.Scheme != "https" {
		return conn, err
	}
	// net/http maps the proxy's host to ASCII in addr, as it does for the
	// handshake it would make itself.
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		conn.Close()
		return nil, err
	}
	tc := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: d.roots, ServerName: host})
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

// verifyServer runs Go's standard verification against host and, only if
// the host name alone fails, lets a certificate without a DNS subject
// alternative name match its common name, as mcp-remote does through Node's
// tls.checkServerIdentity. It returns the x509 error so that classify can
// name it, and warns once per host in warned that matches by common name.
func verifyServer(host string, roots *x509.CertPool, log *slog.Logger, warned *sync.Map) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}
		leaf := cs.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, cert := range cs.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		opts := x509.VerifyOptions{
			DNSName:       host,
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		_, err := leaf.Verify(opts)
		var hostErr x509.HostnameError
		if err == nil || !errors.As(err, &hostErr) || !mayMatchCommonName(leaf, host) {
			return err
		}
		opts.DNSName = ""
		chains, chainErr := leaf.Verify(opts)
		if chainErr != nil {
			return chainErr
		}
		if nameConstrained(chains) || !matchesCommonName(leaf, host) {
			return err
		}
		if _, loaded := warned.LoadOrStore(host, true); !loaded {
			log.Warn("server certificate has no DNS subject alternative name; matched its common name instead",
				"host", host, "common_name", leaf.Subject.CommonName)
		}
		return nil
	}
}

// mayMatchCommonName reports whether Node would compare host with the
// certificate's common name: the certificate has no DNS name and host is
// not an IP address.
func mayMatchCommonName(leaf *x509.Certificate, host string) bool {
	return leaf.Subject.CommonName != "" && len(leaf.DNSNames) == 0 && !isIPLiteral(host)
}

// isIPLiteral reports whether host is an IP address, including an IPv6
// address with a zone and an address with a trailing dot, which
// net.ParseIP rejects but the resolver still treats as an address.
func isIPLiteral(host string) bool {
	_, err := netip.ParseAddr(strings.TrimSuffix(host, "."))
	return err == nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// matchesCommonName matches host against the common name with Go's DNS name
// rules. Like Node, it accepts a wildcard only as the whole first label of a
// name with at least three labels, so "*.test" matches nothing.
func matchesCommonName(leaf *x509.Certificate, host string) bool {
	cn := leaf.Subject.CommonName
	if labels := strings.Split(cn, "."); strings.Contains(cn, "*") &&
		(labels[0] != "*" || len(labels) < 3 || strings.Contains(strings.Join(labels[1:], "."), "*")) {
		return false
	}
	byCommonName := *leaf
	byCommonName.DNSNames = []string{cn}
	return byCommonName.VerifyHostname(host) == nil
}

// nameConstrained reports whether a CA in any chain has name constraints.
// Go checks them against subject alternative names only, so a common name
// match could step around them.
func nameConstrained(chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		for _, ca := range chain[1:] {
			if ca.PermittedDNSDomainsCritical || len(ca.PermittedDNSDomains) > 0 || len(ca.ExcludedDNSDomains) > 0 ||
				len(ca.PermittedIPRanges) > 0 || len(ca.ExcludedIPRanges) > 0 ||
				len(ca.PermittedEmailAddresses) > 0 || len(ca.ExcludedEmailAddresses) > 0 ||
				len(ca.PermittedURIDomains) > 0 || len(ca.ExcludedURIDomains) > 0 {
				return true
			}
		}
	}
	return false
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
