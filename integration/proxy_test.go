package integration

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockoauth"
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
	withUser.User = url.UserPassword("proxy-account", "secret")
	h := startBridge(t, binary("HTTPS_PROXY="+withUser.String()), onTestHost(t, srv.URL))
	h.initialize("2025-06-18")

	token := base64.StdEncoding.EncodeToString([]byte("proxy-account:secret"))
	if c := within(t, "CONNECT", proxy.Connects); c.Authorization != "Basic "+token {
		t.Errorf("Proxy-Authorization = %q, want %q", c.Authorization, "Basic "+token)
	}
	h.p.stdin.Close()
	if code := h.wait(); code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	log := h.logText()
	if !strings.Contains(log, "source=env proxy="+proxy.URL+"\n") {
		t.Errorf("log does not show the proxy as scheme://host:port:\n%s", log)
	}
	for _, credential := range []string{"proxy-account", "secret", token} {
		if strings.Contains(log, credential) {
			t.Errorf("log contains %q:\n%s", credential, log)
		}
	}
}

func TestProxyRouteIsPerHost(t *testing.T) {
	srv := mockmcp.New(t)
	proxy := mockmcp.StartProxy(t)
	serverURL := onTestHost(t, srv.URL)
	as := mockoauth.New(t, serverURL)
	srv.Wrap(as.Protect)
	// Without a registration endpoint the sign-in stops before it opens a
	// browser, after it has read the authorization server's metadata.
	as.EditMetadata(func(m map[string]any) { delete(m, "registration_endpoint") })
	h := startBridge(t, binary("HTTPS_PROXY="+proxy.URL), serverURL)
	res := h.call(0, "initialize", initializeParams("2025-06-18"))
	if e := wireError(res); e == nil || !strings.Contains(e.Message, "no registration_endpoint") {
		t.Fatalf("initialize = %v, want the error about the metadata", res.Error)
	}
	h.p.stdin.Close()
	h.wait()

	asHost := hostPort(t, as.Issuer)
	for len(proxy.Connects) > 0 {
		if c := <-proxy.Connects; c.Target != hostPort(t, serverURL) {
			t.Errorf("CONNECT %s, want only %s", c.Target, hostPort(t, serverURL))
		}
	}
	log := h.logText()
	for _, want := range []string{
		"host=" + hostPort(t, serverURL) + " source=env proxy=" + proxy.URL,
		"host=" + asHost + " source=direct proxy=direct",
	} {
		if strings.Count(log, " "+want+"\n") != 1 {
			t.Errorf("log does not show the route %q once:\n%s", want, log)
		}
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
	rawReply := func(reply string) func(t *testing.T) string {
		return func(t *testing.T) string {
			p := mockmcp.StartProxy(t)
			p.SetRawReply(func(*http.Request) string { return reply })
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
		{"closed during CONNECT", rawReply(""), "proxy", false},
		{"malformed CONNECT reply", rawReply("NOT-HTTP\r\n\r\n"), "proxy", false},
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

func TestProxyAuthFailureWhileShuttingDownExits1(t *testing.T) {
	for _, tr := range []transport{streamableViaAuto, legacySSE} {
		t.Run(tr.name, func(t *testing.T) {
			srv := tr.newServer(t)
			proxy := mockmcp.StartProxy(t)
			proxy.SetStatus(http.StatusProxyAuthRequired)
			release := proxy.Hold()
			h := startBridge(t, binary("HTTPS_PROXY="+proxy.URL), onTestHost(t, srv.URL), tr.config)
			h.send(`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`)
			within(t, "CONNECT", proxy.Connects)
			h.p.stdin.Close()
			release()
			if code := h.wait(); code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if got := h.errorClass(); got != "proxy_auth_required" {
				t.Errorf("class = %q, want proxy_auth_required", got)
			}
		})
	}
}

func TestDeleteFailureIsClassifiedAndExits0(t *testing.T) {
	srv := mockmcp.New(t)
	proxy := mockmcp.StartProxy(t)
	srv.Handle("initialize", func(e *mockmcp.Exchange) {
		proxy.SetStatus(http.StatusProxyAuthRequired)
		e.SetHeader("Connection", "close")
		e.SetHeader("Mcp-Session-Id", mockmcp.SessionID)
		e.Reply(mockmcp.InitializeResult("2026-07-28"))
	})
	h := startBridge(t, binary("HTTPS_PROXY="+proxy.URL), onTestHost(t, srv.URL))
	h.call(0, "initialize", initializeParams("2026-07-28"))
	h.p.stdin.Close()
	if code := h.wait(); code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if log := h.logText(); !regexp.MustCompile(`msg="delete session failed" .*class=proxy_auth_required`).MatchString(log) {
		t.Errorf("log does not show the classified DELETE failure:\n%s", log)
	}
}

func TestProxyStatusTextIsNotLogged(t *testing.T) {
	srv := mockmcp.New(t)
	proxy := mockmcp.StartProxy(t)
	proxy.SetRawReply(func(r *http.Request) string {
		return "HTTP/1.1 502 rejected " + r.Header.Get("Proxy-Authorization") + "\r\nContent-Length: 0\r\n\r\n"
	})
	withUser, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	withUser.User = url.UserPassword("proxy-account", "secret")
	h := startBridge(t, binary("HTTPS_PROXY="+withUser.String()), onTestHost(t, srv.URL))
	res := h.call(0, "initialize", initializeParams("2025-06-18"))

	token := base64.StdEncoding.EncodeToString([]byte("proxy-account:secret"))
	if e := wireError(res); e == nil || !strings.Contains(e.Message, "502") || strings.Contains(e.Message, token) {
		t.Errorf("initialize error = %v, want the 502 status without the Proxy-Authorization echo", res.Error)
	}
	if got := h.errorClass(); got != "proxy" {
		t.Errorf("class = %q, want proxy", got)
	}
	if log := h.logText(); strings.Contains(log, token) {
		t.Errorf("log contains the Proxy-Authorization token:\n%s", log)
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
