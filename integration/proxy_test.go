package integration

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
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

func TestEnvProxyLegacySSE(t *testing.T) {
	srv := mockmcp.NewLegacy(t)
	proxy := mockmcp.StartProxy(t)
	serverURL := onTestHost(t, srv.URL)
	h := startBridge(t, binary("HTTPS_PROXY="+proxy.URL), serverURL)
	h.initialize("2025-06-18")
	if res := h.call(1, "ping", nil); res.Error != nil {
		t.Fatalf("ping: %v", res.Error)
	}
	if c := within(t, "CONNECT", proxy.Connects); c.Target != hostPort(t, serverURL) {
		t.Errorf("CONNECT %s, want %s", c.Target, hostPort(t, serverURL))
	}
	if log := h.logText(); !strings.Contains(log, "transport=sse") {
		t.Errorf("log does not show the legacy transport:\n%s", log)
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

func TestNoProxyBypassesEnvProxy(t *testing.T) {
	srv := mockmcp.New(t)
	proxy := mockmcp.StartProxy(t)
	h := startBridge(t, binary("HTTPS_PROXY="+proxy.URL, "NO_PROXY="+mockmcp.TestHost), onTestHost(t, srv.URL))
	h.initializeFails()
	if got := h.errorClass(); got != "dns" {
		t.Errorf("class = %q, want dns", got)
	}
	if n := len(proxy.Connects); n != 0 {
		t.Errorf("the proxy got %d CONNECT requests, want none", n)
	}
}

func TestProxyFailuresAreClassified(t *testing.T) {
	refusing := func(status int) func(t *testing.T) string {
		return func(t *testing.T) string {
			p := mockmcp.StartProxy(t)
			p.SetStatus(status)
			return p.URL
		}
	}
	closedPort := func(t *testing.T) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return "http://" + l.Addr().String()
	}
	for _, c := range []struct {
		name  string
		proxy func(t *testing.T) string
		class string
		exits bool
	}{
		{"407", refusing(http.StatusProxyAuthRequired), "proxy_auth_required", true},
		{"502", refusing(http.StatusBadGateway), "proxy", false},
		{"unreachable", closedPort, "proxy", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := mockmcp.New(t)
			h := startBridge(t, binary("HTTPS_PROXY="+c.proxy(t)), onTestHost(t, srv.URL))
			h.initializeFails()
			if got := h.errorClass(); got != c.class {
				t.Errorf("class = %q, want %q", got, c.class)
			}
			if c.exits {
				if code := h.wait(); code != 1 {
					t.Errorf("exit code = %d, want 1", code)
				}
			}
		})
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
