package bridge

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
)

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
	{"tls_handshake", func(err error) bool {
		return isOp(err, "remote error") || isType[tls.AlertError](err) || isType[tls.RecordHeaderError](err) ||
			isType[*tls.CertificateVerificationError](err)
	}},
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
