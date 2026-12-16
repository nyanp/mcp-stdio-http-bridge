package integration

import (
	"crypto/tls"
	"net"
	"runtime"
	"strings"
	"testing"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockoauth"
)

const commonNameWarning = "matched its common name"

// windowsMatchesCommonName is set where TestMain puts the test CA in the
// Windows root store. Go then verifies with Windows first, and its SSL
// policy matches the common name of a certificate without a SAN, for an IP
// address too, before the bridge's own fallback runs.
var windowsMatchesCommonName = runtime.GOOS == "windows"

func TestCertificateWithoutSANMatchesItsCommonName(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewWithTLS(t, mockmcp.TLSOptions{Cert: &mockmcp.CertSpec{CommonName: "localhost"}})
		h := startBridge(t, m, atHost(t, srv.URL, "localhost"))
		h.initialize("2025-06-18")
		if res := h.call(1, "ping", nil); res.Error != nil {
			t.Errorf("ping: %v", res.Error)
		}
		if logs := h.logText(); !windowsMatchesCommonName && !strings.Contains(logs, commonNameWarning) {
			t.Errorf("log has no warning about the common name:\n%s", logs)
		}
	})
}

func TestCertificateHostNameFailures(t *testing.T) {
	cases := []struct {
		name  string
		cert  mockmcp.CertSpec
		host  string
		class string
	}{
		{"common name does not match", mockmcp.CertSpec{CommonName: "other.test"}, "localhost", "tls_hostname_mismatch"},
		{"SAN does not match, common name does", mockmcp.CertSpec{CommonName: "localhost", DNSNames: []string{"other.test"}}, "localhost", "tls_hostname_mismatch"},
		{"IP host is never matched by common name", mockmcp.CertSpec{CommonName: "127.0.0.1"}, "127.0.0.1", "tls_hostname_mismatch"},
		{"untrusted issuer", mockmcp.CertSpec{CommonName: "localhost", UntrustedCA: true}, "localhost", "tls_unknown_authority"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if windowsMatchesCommonName && net.ParseIP(c.host) != nil {
				t.Skip("Windows matches the common name of an IP address")
			}
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.NewWithTLS(t, mockmcp.TLSOptions{Cert: &c.cert})
				h := startBridge(t, m, atHost(t, srv.URL, c.host))
				h.initializeFails()
				if got := h.errorClass(); got != c.class {
					t.Errorf("class = %q, want %q", got, c.class)
				}
				if logs := h.logText(); strings.Contains(logs, commonNameWarning) {
					t.Errorf("the bridge matched the common name:\n%s", logs)
				}
			})
		})
	}
}

// rejected is untrusted and names no host the bridge connects to, so every
// part of the verification rejects it.
var rejected = mockmcp.TLSOptions{Cert: &mockmcp.CertSpec{CommonName: "other.test", UntrustedCA: true}}

func TestInsecureSkipTLSVerifyAcceptsAnyCertificate(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewWithTLS(t, rejected)
		h := startBridgeWith(t, m, srv.URL, map[string]any{"insecure_skip_tls_verify": true})
		h.initialize("2025-06-18")
		if res := h.call(1, "ping", nil); res.Error != nil {
			t.Errorf("ping: %v", res.Error)
		}
		if logs := h.logText(); !strings.Contains(logs, "TLS certificate verification is disabled") {
			t.Errorf("log has no warning about disabled verification:\n%s", logs)
		}
	})
}

func TestWithoutInsecureSkipTLSVerifyTheSameCertificateFails(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewWithTLS(t, rejected)
		h := startBridgeWith(t, m, srv.URL, map[string]any{"insecure_skip_tls_verify": false})
		h.initializeFails()
		if got := h.errorClass(); got != "tls_hostname_mismatch" {
			t.Errorf("class = %q, want tls_hostname_mismatch", got)
		}
	})
}

func TestSignInWithAuthorizationServerCertificateWithoutSAN(t *testing.T) {
	srv := mockmcp.New(t)
	as := mockoauth.NewWithTLS(t, srv.URL, mockmcp.TLSOptions{Cert: &mockmcp.CertSpec{CommonName: "localhost"}})
	as.Origin = atHost(t, as.Origin, "localhost")
	as.Issuer = as.Origin + "/oauth"
	as.ResetMetadata()

	// The user's own browser, not the bridge, opens the authorization URL, so
	// it accepts the certificate and leaves the bridge's own requests to the
	// authorization server as what this test checks.
	e := newAuthEnvWith(t, srv, as, &tls.Config{InsecureSkipVerify: true}, nil)
	h := e.start()
	e.ready(h)
	e.wantBrowsers(1)
	if logs := h.logText(); !windowsMatchesCommonName && !strings.Contains(logs, commonNameWarning) {
		t.Errorf("log has no warning about the common name:\n%s", logs)
	}
}
