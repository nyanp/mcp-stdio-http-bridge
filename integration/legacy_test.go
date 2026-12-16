package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockoauth"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
)

func TestLegacyInitializeNegotiatesOlderVersion(t *testing.T) {
	for _, version := range app.TestedProtocolVersions {
		t.Run(version, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.NewLegacy(t)
				h := legacySSE.start(t, m, srv)
				res := h.initialize(version)

				var got, want any
				json.Unmarshal(res.Result, &got)
				json.Unmarshal(mustJSON(mockmcp.InitializeResult("2024-11-05")), &want)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("initialize result = %s\nwant %s", res.Result, mustJSON(want))
				}
				h.call(1, "ping", nil)
				for _, hd := range srv.Headers() {
					if hd.SessionID != "" || hd.ProtocolVersion != "" {
						t.Errorf("legacy request carried Streamable HTTP headers: %v", hd)
					}
				}
			})
		})
	}
}

func TestSDKClientAcceptsLegacyVersion(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewLegacy(t)
		srv.Handle("tools/list", func(e *mockmcp.Exchange) {
			e.Reply(map[string]any{"tools": []any{map[string]any{"name": "echo", "inputSchema": map[string]any{"type": "object"}}}})
		})
		dir := t.TempDir()
		cfg := writeConfig(t, m, dir, srv.URL, map[string]any{"transport": "sse"})
		p := m.start(t, dir, []string{"--log-file", filepath.Join(dir, "bridge.log"), "--config", cfg})
		client := mcp.NewClient(&mcp.Implementation{Name: "host", Version: "1"}, nil)
		cs, err := client.Connect(context.Background(), &mcp.IOTransport{Reader: io.NopCloser(p.stdout), Writer: p.stdin}, nil)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		if v := cs.InitializeResult().ProtocolVersion; v != "2024-11-05" {
			t.Errorf("negotiated version = %q", v)
		}
		tools, err := cs.ListTools(context.Background(), nil)
		if err != nil || len(tools.Tools) != 1 {
			t.Errorf("tools/list = %v, %v", tools, err)
		}
		cs.Close()
		if code := within(t, "exit", p.exited); code != 0 {
			t.Errorf("exit code = %d", code)
		}
	})
}

func TestLegacyStreamDropFailsPendingAndExits(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewLegacy(t)
		started := make(chan struct{})
		srv.Handle("tools/call", func(e *mockmcp.Exchange) {
			close(started)
			e.Wait(nil)
		})
		h := legacySSE.start(t, m, srv)
		h.initialize("2025-06-18")
		stream := within(t, "event stream", srv.Streams)

		h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`)
		within(t, "tool start", started)
		stream.Drop()
		res := h.response(1)
		if e := wireError(res); e == nil || e.Code != jsonrpc.CodeInternalError || !strings.Contains(e.Message, "SSE stream ended") {
			t.Errorf("response = %s %v, want -32603 for the dropped stream", res.Result, res.Error)
		}
		if code := h.wait(); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
	})
}

func TestLegacyPostsInOrder(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewLegacy(t)
		h := legacySSE.start(t, m, srv)
		h.initialize("2025-06-18")
		received(t, srv, "notifications/initialized", isMethod("notifications/initialized"))
		for i := range 20 {
			h.send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t","progress":%d}}`, i))
		}
		for i := range 20 {
			got := within(t, "notification", srv.Received).(*jsonrpc.Request)
			if want := fmt.Sprintf(`"progress":%d}`, i); !strings.Contains(string(got.Params), want) {
				t.Fatalf("notification %d has params %s", i, got.Params)
			}
		}
	})
}

func TestLegacyStreamDropAnswersEveryPendingRequest(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		const n = 100
		srv := mockmcp.NewLegacy(t)
		started := make(chan struct{}, n)
		srv.Handle("tools/call", func(e *mockmcp.Exchange) {
			e.Stream()
			started <- struct{}{}
			e.Wait(nil)
		})
		h := legacySSE.start(t, m, srv)
		h.initialize("2025-06-18")
		stream := within(t, "event stream", srv.Streams)
		for i := 1; i <= n; i++ {
			h.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"slow"}}`, i))
		}
		for range n {
			within(t, "tool start", started)
		}
		stream.Drop()
		h.send(`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`)
		for i := 1; i <= n; i++ {
			if e := wireError(h.response(i)); e == nil || e.Code != jsonrpc.CodeInternalError {
				t.Fatalf("response %d is not -32603", i)
			}
		}
		if code := h.wait(); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
	})
}

func TestLegacyUntrustedEndpointIsRefused(t *testing.T) {
	cases := map[string]func(u *url.URL) string{
		"other host":      func(u *url.URL) string { return "https://evil.example:" + u.Port() + "/mcp/messages" },
		"scheme-relative": func(u *url.URL) string { return "//evil.example/mcp/messages" },
		"other port":      func(u *url.URL) string { return "https://" + u.Hostname() + ":1/mcp/messages" },
		"http":            func(u *url.URL) string { return "http://" + u.Host + "/mcp/messages" },
		"user info":       func(u *url.URL) string { return "https://user@" + u.Host + "/mcp/messages" },
		"garbage":         func(*url.URL) string { return "%zz?token=endpoint-secret" },
	}
	for name, endpoint := range cases {
		t.Run(name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.NewLegacy(t)
				u, _ := url.Parse(srv.URL)
				srv.SetEndpoint(endpoint(u))
				h := legacySSE.start(t, m, srv)
				h.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
				res := h.response(0)
				if e := wireError(res); e == nil || !strings.Contains(e.Message, "untrusted SSE endpoint") {
					t.Errorf("initialize = %s %v, want an untrusted endpoint error", res.Result, res.Error)
				}
				if code := h.wait(); code != 1 {
					t.Errorf("exit code = %d, want 1", code)
				}
				if len(srv.Received) > 0 {
					t.Errorf("the server received a POST")
				}
				wantNoSecret(t, h, res, "endpoint-secret")
			})
		})
	}
}

func TestLegacyAbsoluteSameOriginEndpoint(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewLegacy(t)
		u, _ := url.Parse(srv.URL)
		srv.SetEndpoint("HTTPS://" + u.Host + mockmcp.LegacyEndpoint)
		h := legacySSE.start(t, m, srv)
		h.initialize("2025-06-18")
		if res := h.call(1, "ping", nil); res.Error != nil {
			t.Errorf("ping: %v", res.Error)
		}
	})
}

func TestLegacyRemoteFailuresBecomeJSONRPCErrors(t *testing.T) {
	reply := `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`
	cases := []struct {
		name string
		h    mockmcp.Handler
		want string
	}{
		{"401", httpError(401, "text/plain", "login required"), "401"},
		{"403", httpError(403, "text/plain", "forbidden"), "403"},
		{"500", httpError(500, "text/plain", "boom"), "500"},
		{"503 with a success body", httpError(503, "application/json", reply), "503"},
		{"response without result or error", func(e *mockmcp.Exchange) {
			e.Stream().SendRaw("data: {\"jsonrpc\":\"2.0\",\"id\":1}\n\n")
		}, "neither result nor error"},
		{"connection aborted", func(e *mockmcp.Exchange) {
			panic(http.ErrAbortHandler)
		}, "remote request failed"},
		{"undecodable message, then the reply", func(e *mockmcp.Exchange) {
			e.Stream().SendRaw("data: {not json\n\n")
			e.Stream().SendRaw("data: " + reply + "\n\n")
		}, ""},
		{"reply for another request, then the reply", func(e *mockmcp.Exchange) {
			e.Stream().SendRaw("data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}\n\n")
			e.Stream().SendRaw("data: " + reply + "\n\n")
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.NewLegacy(t)
				srv.Handle("tools/call", c.h)
				h := legacySSE.start(t, m, srv)
				h.initialize("2025-06-18")
				res := h.call(1, "tools/call", map[string]any{"name": "x"})
				rpcErr := wireError(res)
				switch {
				case c.want == "" && (rpcErr != nil || string(res.Result) != `{"ok":true}`):
					t.Errorf("response = %s %v, want the reply", res.Result, res.Error)
				case c.want != "" && (rpcErr == nil || rpcErr.Code != jsonrpc.CodeInternalError || !strings.Contains(rpcErr.Message, c.want)):
					t.Errorf("response = %s %v, want -32603 mentioning %q", res.Result, res.Error, c.want)
				}
				if res := h.call(2, "ping", nil); res.Error != nil {
					t.Errorf("ping after failure: %v", res.Error)
				}
				h.p.stdin.Close()
				if code := h.wait(); code != 0 {
					t.Errorf("exit code = %d, want 0", code)
				}
				if len(h.backlog) > 0 {
					t.Errorf("unexpected messages: %s", describeAll(h.backlog))
				}
			})
		})
	}
}

func TestLegacyFatalErrors(t *testing.T) {
	cases := map[string]struct {
		setup func(*mockmcp.Server)
		want  string
	}{
		"GET 401":      {func(s *mockmcp.Server) { s.SetGETStatus(401) }, "401"},
		"GET 404":      {func(s *mockmcp.Server) { s.SetGETStatus(404) }, "404"},
		"session gone": {func(s *mockmcp.Server) { s.Expire() }, "session expired"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.NewLegacy(t)
				c.setup(srv)
				h := legacySSE.start(t, m, srv)
				h.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
				res := h.response(0)
				if e := wireError(res); e == nil || !strings.Contains(e.Message, c.want) {
					t.Errorf("initialize = %s %v, want an error mentioning %q", res.Result, res.Error, c.want)
				}
				if code := h.wait(); code != 1 {
					t.Errorf("exit code = %d, want 1", code)
				}
			})
		})
	}
}

func TestAutoTransport(t *testing.T) {
	cases := []struct {
		name      string
		postFails int
		config    string
		legacy    bool
	}{
		{"405 falls back", 405, "", true},
		{"404 falls back", 404, "", true},
		{"400 falls back", 400, "", true},
		{"401 does not fall back", 401, "", false},
		{"403 does not fall back", 403, "", false},
		{"500 does not fall back", 500, "", false},
		{"streamable-http never falls back", 405, "streamable-http", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.NewLegacy(t)
				srv.SetPOSTStatus(c.postFails)
				h := startBridge(t, m, srv.URL, c.config)
				h.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
				for _, n := range []string{"a", "b", "c"} {
					h.send(`{"jsonrpc":"2.0","method":"notifications/` + n + `"}`)
				}
				res := h.response(0)
				if !c.legacy {
					if e := wireError(res); e == nil || !strings.Contains(e.Message, http.StatusText(c.postFails)) {
						t.Errorf("initialize = %s %v, want the HTTP %d error", res.Result, res.Error, c.postFails)
					}
					if len(srv.Streams) > 0 {
						t.Errorf("the bridge opened an SSE stream after HTTP %d", c.postFails)
					}
					return
				}
				if res.Error != nil || !strings.Contains(string(res.Result), `"protocolVersion":"2024-11-05"`) {
					t.Fatalf("initialize = %s %v", res.Result, res.Error)
				}
				if first := within(t, "first POST", srv.Received); !isMethod("initialize")(first) {
					t.Errorf("first message on the legacy endpoint = %s", describeAll([]jsonrpc.Message{first}))
				}
				for _, n := range []string{"a", "b", "c"} {
					if got := within(t, "held notification", srv.Received); !isMethod("notifications/" + n)(got) {
						t.Errorf("held notifications out of order: got %s, want notifications/%s", describeAll([]jsonrpc.Message{got}), n)
					}
				}
				if res := h.call(1, "ping", nil); res.Error != nil {
					t.Errorf("ping: %v", res.Error)
				}
				logs, _ := os.ReadFile(h.logFile)
				if !strings.Contains(string(logs), "transport=sse") {
					t.Errorf("log does not name the chosen transport:\n%s", logs)
				}
			})
		})
	}
}

func TestAutoKeepsStreamableHTTP(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.New(t)
		h := startBridge(t, m, srv.URL)
		h.initialize("2025-06-18")
		h.call(1, "ping", nil)
		if hd := srv.Headers(); hd[0].Method != http.MethodPost {
			t.Errorf("first request = %v, want the initialize POST", hd[0])
		}
		logs, _ := os.ReadFile(h.logFile)
		if !strings.Contains(string(logs), "transport=streamable-http") {
			t.Errorf("log does not name the chosen transport:\n%s", logs)
		}
	})
}

// TestOAuthLegacySSE signs in when the event stream gets 401, then refreshes
// when a message POST gets 401, so the token reaches both kinds of request.
func TestOAuthLegacySSE(t *testing.T) {
	e := newAuthEnvFor(t, mockmcp.NewLegacy(t), map[string]string{"transport": "sse"})
	e.mcp.Handle("tools/call", func(ex *mockmcp.Exchange) { ex.Reply(map[string]any{"content": []any{}}) })
	h := e.start()
	h.initialize("2025-06-18")
	if m := within(t, "401", e.as.Unauthorized); m != http.MethodGet {
		t.Errorf("first 401 was for %s, want the event stream GET", m)
	}
	e.wantBrowsers(1)
	received(t, e.mcp, "notifications/initialized", isMethod("notifications/initialized"))

	e.as.ExpireAccessTokens()
	h.callOK(1, "tools/call")
	if m := within(t, "401", e.as.Unauthorized); m != http.MethodPost {
		t.Errorf("second 401 was for %s, want a message POST", m)
	}
	if st := e.as.Stats(); st.Refreshes != 1 {
		t.Errorf("refreshes = %d, want 1", st.Refreshes)
	}
	e.wantBrowsers(1)
	h.stop()
}

func TestLegacyEndpointQueryStaysOutOfErrors(t *testing.T) {
	const secret = "endpoint-query-secret"
	srv := mockmcp.NewLegacy(t)
	srv.SetEndpoint(mockmcp.LegacyEndpoint + "&token=" + secret)
	e := newAuthEnvFor(t, srv, map[string]string{"transport": "auto"})
	h := e.start()
	e.ready(h)
	e.as.RevokeAll()
	e.as.SetMode(mockoauth.Deny)
	res := h.call(1, "ping", nil)
	h.stop()
	e.wantBrowsers(2)
	if e := wireError(res); e == nil || !strings.Contains(e.Message, "access_denied") {
		t.Fatalf("ping = %v, want the denied sign-in", res.Error)
	}
	wantNoSecret(t, h, res, secret)
}
