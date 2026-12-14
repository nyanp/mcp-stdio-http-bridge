package bridge

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
)

var errTLSHandshake = errors.New("TLS handshake failed")

var errorClasses = []struct {
	name  string
	match func(error) bool
}{
	{"proxy_auth_required", func(err error) bool { return errors.Is(err, ErrProxyAuthRequired) }},
	{"proxy", func(err error) bool { return errors.Is(err, errProxyConnect) || isOp(err, "proxyconnect") }},
	{"tls_unknown_authority", isType[x509.UnknownAuthorityError]},
	{"tls_hostname_mismatch", isType[x509.HostnameError]},
	{"tls_expired", func(err error) bool {
		e, ok := errors.AsType[x509.CertificateInvalidError](err)
		return ok && e.Reason == x509.Expired
	}},
	{"tls_handshake", func(err error) bool { return errors.Is(err, errTLSHandshake) }},
	{"dns", isType[*net.DNSError]},
}

func classify(err error) string {
	for _, c := range errorClasses {
		if c.match(err) {
			return c.name
		}
	}
	return ""
}

func classAttr(err error) slog.Attr {
	if class := classify(err); class != "" {
		return slog.String("class", class)
	}
	return slog.Attr{}
}

func isType[E error](err error) bool {
	_, ok := errors.AsType[E](err)
	return ok
}

func isOp(err error, op string) bool {
	e, ok := errors.AsType[*net.OpError](err)
	return ok && e.Op == op
}

type tracedTransport struct {
	*http.Transport
}

func (t *tracedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var connected, handshakeFailed atomic.Bool
	var handshakes atomic.Int32
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		TLSHandshakeStart: func() { handshakes.Add(1) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				handshakeFailed.Store(true)
			}
		},
	}
	resp, err := t.Transport.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	switch {
	case err == nil, errors.Is(err, ErrProxyAuthRequired), errors.Is(err, errProxyConnect):
	case handshakeFailed.Load():
		err = fmt.Errorf("%w: %w", errTLSHandshake, err)
	case t.inProxyConnect(req, connected.Load(), handshakes.Load()):
		err = fmt.Errorf("%w: %w", errProxyConnect, err)
	}
	return resp, err
}

func (t *tracedTransport) inProxyConnect(req *http.Request, connected bool, handshakes int32) bool {
	if t.Proxy == nil || !connected {
		return false
	}
	proxy, err := t.Proxy(req)
	if err != nil || proxy == nil {
		return false
	}
	if proxy.Scheme == "https" {
		return handshakes == 1
	}
	return handshakes == 0
}
