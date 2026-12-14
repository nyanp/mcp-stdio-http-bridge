package proxy

import (
	"bytes"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"
)

type fakeWinHTTP struct {
	settings    winSettings
	settingsErr error
	auto        string
	autoErr     error

	autoCalls []autoCall
}

type autoCall struct {
	target     string
	autoDetect bool
	pacURL     string
}

func (f *fakeWinHTTP) ieSettings() (winSettings, error) { return f.settings, f.settingsErr }

func (f *fakeWinHTTP) autoProxy(target string, autoDetect bool, pacURL string) (string, error) {
	f.autoCalls = append(f.autoCalls, autoCall{target, autoDetect, pacURL})
	return f.auto, f.autoErr
}

func TestWindowsRoute(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	errFailed := errors.New("ERROR_WINHTTP_AUTODETECTION_FAILED")
	cases := []struct {
		name   string
		target string
		win    fakeWinHTTP
		source Source
		proxy  string
	}{
		{"no settings", "", fakeWinHTTP{}, "direct", ""},
		{"settings unreadable", "", fakeWinHTTP{settings: winSettings{Proxy: "p:8080"}, settingsErr: errFailed}, "direct", ""},
		{"static host and port", "", fakeWinHTTP{settings: winSettings{Proxy: "proxy.corp:8080"}}, "windows-static", "http://proxy.corp:8080"},
		{"static default port", "", fakeWinHTTP{settings: winSettings{Proxy: "proxy.corp"}}, "windows-static", "http://proxy.corp:80"},
		{"static http prefix", "", fakeWinHTTP{settings: winSettings{Proxy: "http://proxy.corp:3128"}}, "windows-static", "http://proxy.corp:3128"},
		{"static https prefix", "", fakeWinHTTP{settings: winSettings{Proxy: "HTTPS://proxy.corp:8443/"}}, "windows-static", "https://proxy.corp:8443"},
		{"static https default port", "", fakeWinHTTP{settings: winSettings{Proxy: "https://proxy.corp"}}, "windows-static", "https://proxy.corp:443"},
		{"static IPv6", "", fakeWinHTTP{settings: winSettings{Proxy: "[2001:db8::1]:8080"}}, "windows-static", "http://[2001:db8::1]:8080"},
		{"static list uses the first", "", fakeWinHTTP{settings: winSettings{Proxy: "a.corp:1;b.corp:2"}}, "windows-static", "http://a.corp:1"},
		{"per scheme uses https", "", fakeWinHTTP{settings: winSettings{Proxy: "http=a.corp:80;https=b.corp:443;socks=c.corp:1080"}}, "windows-static", "http://b.corp:443"},
		{"per scheme is case-insensitive", "", fakeWinHTTP{settings: winSettings{Proxy: "HTTPS=b.corp:443"}}, "windows-static", "http://b.corp:443"},
		{"per scheme without https is direct", "", fakeWinHTTP{settings: winSettings{Proxy: "http=a.corp:80;socks=c.corp:1080"}}, "windows-static", ""},
		{"socks only is ignored", "", fakeWinHTTP{settings: winSettings{Proxy: "socks://c.corp:1080"}}, "direct", ""},
		{"credentials are rejected", "", fakeWinHTTP{settings: winSettings{Proxy: "http://user:secret@proxy.corp:80"}}, "direct", ""},
		{"bad port", "", fakeWinHTTP{settings: winSettings{Proxy: "proxy.corp:http"}}, "direct", ""},

		{"bypass <local> plain name", "https://intranet/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "<local>"}}, "windows-static", ""},
		{"bypass <local> dotted name", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "<local>"}}, "windows-static", "http://p:1"},
		{"bypass <local> IP", "https://[fe80::1]/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "<local>"}}, "windows-static", "http://p:1"},
		{"bypass glob", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "*.example.com"}}, "windows-static", ""},
		{"bypass is case-insensitive", "https://MCP.Example.COM/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "*.EXAMPLE.com"}}, "windows-static", ""},
		{"bypass exact host", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "mcp.example.com"}}, "windows-static", ""},
		{"bypass other host", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "example.com;other.example.com"}}, "windows-static", "http://p:1"},
		{"bypass IP glob", "https://10.1.2.3/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "10.*"}}, "windows-static", ""},
		{"bypass with scheme", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "https://mcp.example.com"}}, "windows-static", ""},
		{"bypass with http scheme", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "http://mcp.example.com"}}, "windows-static", "http://p:1"},
		{"bypass with scheme is case-insensitive", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "HTTPS://*.example.com"}}, "windows-static", ""},
		{"bypass with matching port", "https://mcp.example.com:8443/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "*.example.com:8443"}}, "windows-static", ""},
		{"bypass with default port", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "*.example.com:443"}}, "windows-static", ""},
		{"bypass with other port", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: "*.example.com:8443"}}, "windows-static", "http://p:1"},
		{"bypass separators", "", fakeWinHTTP{settings: winSettings{Proxy: "p:1", Bypass: " a.test , b.test\tmcp.example.com "}}, "windows-static", ""},

		{"loopback name", "https://localhost:9000/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", AutoDetect: true}}, "direct", ""},
		{"loopback IPv4", "https://127.0.0.2:9000/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", AutoDetect: true}}, "direct", ""},
		{"loopback IPv6", "https://[::1]:9000/mcp", fakeWinHTTP{settings: winSettings{Proxy: "p:1", AutoDetect: true}}, "direct", ""},

		{"auto proxy", "", fakeWinHTTP{settings: winSettings{AutoConfigURL: "http://wpad/proxy.pac"}, auto: "pac.corp:8080"}, "windows-auto", "http://pac.corp:8080"},
		{"auto first of a list", "", fakeWinHTTP{settings: winSettings{AutoDetect: true}, auto: "a.corp:1; b.corp:2"}, "windows-auto", "http://a.corp:1"},
		{"auto direct", "", fakeWinHTTP{settings: winSettings{AutoDetect: true, Proxy: "p:1"}, auto: ""}, "windows-auto", ""},
		{"auto DIRECT entry", "", fakeWinHTTP{settings: winSettings{AutoDetect: true, Proxy: "p:1"}, auto: "DIRECT"}, "windows-auto", ""},
		{"auto wins over static", "", fakeWinHTTP{settings: winSettings{AutoDetect: true, Proxy: "p:1"}, auto: "pac.corp:8080"}, "windows-auto", "http://pac.corp:8080"},
		{"auto failure falls back to static", "", fakeWinHTTP{settings: winSettings{AutoDetect: true, Proxy: "p:1"}, autoErr: errFailed}, "windows-static", "http://p:1"},
		{"auto failure without static", "", fakeWinHTTP{settings: winSettings{AutoConfigURL: "http://wpad/proxy.pac"}, autoErr: errFailed}, "direct", ""},
		{"invalid auto result falls back to static", "", fakeWinHTTP{settings: winSettings{AutoDetect: true, Proxy: "p:1"}, auto: "broken.corp:invalid"}, "windows-static", "http://p:1"},
		{"invalid auto result without static", "", fakeWinHTTP{settings: winSettings{AutoDetect: true}, auto: "http://user:secret@pac.corp:8080"}, "direct", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			target := c.target
			if target == "" {
				target = "https://mcp.example.com/mcp"
			}
			u, err := url.Parse(target)
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			r := resolve(u, slog.New(slog.NewTextHandler(&logs, nil)), &c.win)
			got := ""
			if r.URL != nil {
				got = r.URL.String()
			}
			if r.Source != c.source || got != c.proxy {
				t.Errorf("route = %s %q, want %s %q\nlog:\n%s", r.Source, got, c.source, c.proxy, logs.String())
			}
			if strings.Contains(logs.String(), "secret") {
				t.Errorf("log leaks a credential:\n%s", logs.String())
			}
		})
	}
}

func TestLoopbackIgnoresEnvProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.corp:8080")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	for _, target := range []string{"https://LOCALHOST:9000/mcp", "https://localhost/mcp", "https://127.0.0.2:9000/mcp", "https://[::1]:9000/mcp"} {
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		win := &fakeWinHTTP{settings: winSettings{Proxy: "p:1", AutoDetect: true}}
		if r := resolve(u, slog.New(slog.DiscardHandler), win); r.URL != nil || r.Source != "direct" {
			t.Errorf("%s: route = %s %v, want direct", target, r.Source, r.URL)
		}
	}
}

func TestWindowsAutoProxyRequest(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	win := &fakeWinHTTP{settings: winSettings{AutoDetect: true, AutoConfigURL: "http://wpad.corp/proxy.pac"}, auto: "pac.corp:8080"}
	target, _ := url.Parse("https://mcp.example.com:8443/mcp")
	resolve(target, slog.New(slog.DiscardHandler), win)
	want := []autoCall{{"https://mcp.example.com:8443/mcp", true, "http://wpad.corp/proxy.pac"}}
	if len(win.autoCalls) != 1 || win.autoCalls[0] != want[0] {
		t.Errorf("WinHttpGetProxyForUrl calls = %+v, want %+v", win.autoCalls, want)
	}
}

func TestResolveLogsRedactedRoute(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	var logs bytes.Buffer
	target, _ := url.Parse("https://127.0.0.1:9000/mcp")
	r := Resolve(target, slog.New(slog.NewTextHandler(&logs, nil)))
	if r.URL != nil || !strings.Contains(logs.String(), "msg=\"proxy route\" host=127.0.0.1:9000 source=direct proxy=direct") {
		t.Errorf("route %+v, log %q", r, logs.String())
	}
}
