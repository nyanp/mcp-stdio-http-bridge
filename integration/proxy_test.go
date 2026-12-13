package integration

import (
	"encoding/base64"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

func TestEnvProxy(t *testing.T) {
	srv := mockmcp.New(t)
	proxy := mockmcp.StartProxy(t)
	serverURL := onTestHost(t, srv.URL)
	h := startBridge(t, binary("HTTPS_PROXY="+proxy.URL), serverURL)
	h.initialize("2025-06-18")
	h.call(1, "ping", nil)

	if c := within(t, "CONNECT", proxy.Connects); c.Target != hostPort(t, serverURL) {
		t.Errorf("CONNECT %s, want %s", c.Target, hostPort(t, serverURL))
	}
	if log := h.logText(); !strings.Contains(log, "source=env proxy="+proxy.URL) {
		t.Errorf("log does not show the env proxy route:\n%s", log)
	}
}

func TestEnvProxyCredentials(t *testing.T) {
	srv := mockmcp.New(t)
	proxy := mockmcp.StartProxy(t)
	withUser, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	withUser.User = url.UserPassword("user", "secret")
	h := startBridge(t, binary("HTTPS_PROXY="+withUser.String()), onTestHost(t, srv.URL))
	h.initialize("2025-06-18")

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:secret"))
	if c := within(t, "CONNECT", proxy.Connects); c.Authorization != want {
		t.Errorf("Proxy-Authorization = %q, want %q", c.Authorization, want)
	}
	h.p.stdin.Close()
	if code := h.wait(); code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if log := h.logText(); strings.Contains(log, "secret") || !strings.Contains(log, "proxy=http://user:xxxxx@") {
		t.Errorf("log must show the redacted proxy and never the password:\n%s", log)
	}
}

func onTestHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort(mockmcp.TestHost, u.Port())
	return u.String()
}

func hostPort(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func (h *host) logText() string {
	h.t.Helper()
	data, err := os.ReadFile(h.logFile)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}
