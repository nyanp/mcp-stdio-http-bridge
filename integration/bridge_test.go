package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/config"
)

func TestInitializePassesRemoteResultThrough(t *testing.T) {
	for _, version := range app.TestedProtocolVersions {
		t.Run(version, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.New(t)
				h := startBridge(t, m, srv.URL)
				res := h.initialize(version)

				var got, want any
				json.Unmarshal(res.Result, &got)
				json.Unmarshal(mustJSON(mockmcp.InitializeResult(version)), &want)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("initialize result = %s\nwant %s", res.Result, mustJSON(want))
				}

				h.call(1, "ping", nil)
				headers := srv.Headers()
				if headers[0].SessionID != "" || headers[0].ProtocolVersion != "" {
					t.Errorf("initialize carried MCP headers: %v", headers[0])
				}
				for _, hd := range headers[1:] {
					if hd.SessionID != mockmcp.SessionID || hd.ProtocolVersion != version {
						t.Errorf("request after initialize: %v, want session %q and version %q", hd, mockmcp.SessionID, version)
					}
				}
			})
		})
	}
}

func TestToolsListAndCall(t *testing.T) {
	forEachTransport(t, func(t *testing.T, m mode, tr transport) {
		srv := tr.newServer(t)
		tools := map[string]any{"tools": []any{map[string]any{
			"name": "echo", "inputSchema": map[string]any{"type": "object"},
			"annotations": map[string]any{"readOnlyHint": true},
		}}, "nextCursor": "page-2"}
		srv.Handle("tools/list", func(e *mockmcp.Exchange) { e.Reply(tools) })
		srv.Handle("tools/call", func(e *mockmcp.Exchange) {
			var p struct {
				Arguments json.RawMessage `json:"arguments"`
			}
			json.Unmarshal(e.Request.Params, &p)
			e.Reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": string(p.Arguments)}}})
		})
		h := tr.start(t, m, srv)
		h.initialize("2025-06-18")

		res := h.call("list", "tools/list", nil)
		if string(res.Result) != string(mustJSON(tools)) {
			t.Errorf("tools/list = %s, want %s", res.Result, mustJSON(tools))
		}
		res = h.call(7, "tools/call", map[string]any{"name": "echo", "arguments": map[string]any{"text": "日本語"}})
		want := `{"content":[{"text":"{\"text\":\"日本語\"}","type":"text"}]}`
		if string(res.Result) != want {
			t.Errorf("tools/call = %s, want %s", res.Result, want)
		}
	})
}

func TestNotificationsBothDirections(t *testing.T) {
	forEachTransport(t, func(t *testing.T, m mode, tr transport) {
		srv := tr.newServer(t)
		srv.Handle("tools/call", func(e *mockmcp.Exchange) {
			st := e.Stream()
			st.Send(mockmcp.Notification("notifications/progress", map[string]any{"progressToken": "tok", "progress": 1, "total": 2}))
			st.Send(mockmcp.Notification("notifications/message", map[string]any{"level": "info", "data": "hello"}))
			e.ReplyOn(st, map[string]any{"content": []any{}})
		})
		h := tr.start(t, m, srv)
		h.initialize("2025-06-18")

		received(t, srv, "notifications/initialized", isMethod("notifications/initialized"))
		h.send(`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`)
		received(t, srv, "notifications/roots/list_changed", isMethod("notifications/roots/list_changed"))

		h.call(2, "tools/call", map[string]any{"name": "t", "_meta": map[string]any{"progressToken": "tok"}})
		progress := h.request("notifications/progress")
		if !strings.Contains(string(progress.Params), `"progressToken":"tok"`) {
			t.Errorf("progress params = %s", progress.Params)
		}
		h.request("notifications/message")

		stream := within(t, "standalone GET stream", srv.Streams)
		stream.Send(mockmcp.Notification("notifications/tools/list_changed", nil))
		h.request("notifications/tools/list_changed")
	})
}

func TestCancellationFromHost(t *testing.T) {
	forEachTransport(t, func(t *testing.T, m mode, tr transport) {
		srv := tr.newServer(t)
		started := make(chan struct{})
		srv.Handle("tools/call", func(e *mockmcp.Exchange) {
			st := e.Stream()
			st.Send(mockmcp.Notification("notifications/progress", map[string]any{"progressToken": 1, "progress": 0}))
			close(started)
			e.Wait(nil)
		})
		h := tr.start(t, m, srv)
		h.initialize("2025-06-18")

		h.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"slow","_meta":{"progressToken":1}}}`)
		h.request("notifications/progress")
		within(t, "tool start", started)
		h.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5,"reason":"user"}}`)
		got := received(t, srv, "notifications/cancelled", isMethod("notifications/cancelled")).(*jsonrpc.Request)
		if !strings.Contains(string(got.Params), `"requestId":5`) {
			t.Errorf("cancelled params = %s", got.Params)
		}
		if res := h.call(6, "ping", nil); res.Error != nil {
			t.Errorf("ping during a cancelled call: %v", res.Error)
		}
	})
}

func TestServerInitiatedRequestAndCancellation(t *testing.T) {
	forEachTransport(t, func(t *testing.T, m mode, tr transport) {
		srv := tr.newServer(t)
		srv.Handle("tools/call", func(e *mockmcp.Exchange) {
			st := e.Stream()
			st.Send(mockmcp.Request("elicit-1", "elicitation/create", map[string]any{"message": "name?", "requestedSchema": map[string]any{"type": "object"}}))
			answer, _ := awaitReceived(srv, isResponse("elicit-1")).(*jsonrpc.Response)
			if answer == nil {
				return
			}
			st.Send(mockmcp.Request("elicit-2", "elicitation/create", map[string]any{"message": "again?", "requestedSchema": map[string]any{"type": "object"}}))
			st.Send(mockmcp.Notification("notifications/cancelled", map[string]any{"requestId": "elicit-2"}))
			e.ReplyOn(st, map[string]any{"content": []any{map[string]any{"type": "text", "text": string(answer.Result)}}})
		})
		h := tr.start(t, m, srv)
		h.initialize("2025-06-18")

		h.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ask"}}`)
		req := h.request("elicitation/create")
		if req.ID != mustID("elicit-1") {
			t.Fatalf("elicitation id = %v", req.ID.Raw())
		}
		h.sendMsg(&jsonrpc.Response{ID: req.ID, Result: json.RawMessage(`{"action":"accept","content":{"name":"Hanako"}}`)})
		second := h.request("elicitation/create")
		cancel := h.request("notifications/cancelled")
		if second.ID != mustID("elicit-2") || !strings.Contains(string(cancel.Params), `"requestId":"elicit-2"`) {
			t.Errorf("second request %v, cancel %s", second.ID.Raw(), cancel.Params)
		}
		res := h.response(3)
		if !strings.Contains(string(res.Result), `Hanako`) {
			t.Errorf("tool result = %s", res.Result)
		}
	})
}

func TestServerRequestDuringInitialize(t *testing.T) {
	forEachTransport(t, func(t *testing.T, m mode, tr transport) {
		srv := tr.newServer(t)
		srv.Handle("initialize", func(e *mockmcp.Exchange) {
			e.SetHeader("Mcp-Session-Id", mockmcp.SessionID)
			st := e.Stream()
			st.Send(mockmcp.Request("check", "ping", nil))
			if awaitReceived(srv, isResponse("check")) == nil {
				return
			}
			e.ReplyOn(st, mockmcp.InitializeResult("2025-06-18"))
		})
		h := tr.start(t, m, srv)
		h.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
		ping := h.request("ping")
		h.sendMsg(&jsonrpc.Response{ID: ping.ID, Result: json.RawMessage(`{}`)})
		if res := h.response(0); res.Error != nil {
			t.Fatalf("initialize: %v", res.Error)
		}
	})
}

func TestRemoteFailuresBecomeJSONRPCErrors(t *testing.T) {
	cases := []struct {
		name    string
		h       mockmcp.Handler
		want    string
		relayed bool
	}{
		{"401", httpError(401, "text/plain", "login required"), "401", false},
		{"403", httpError(403, "text/plain", "forbidden"), "403", false},
		{"500", httpError(500, "text/plain", "boom"), "500", false},
		{"503 with a success body", func(e *mockmcp.Exchange) {
			e.HTTPError(503, "application/json", `{"jsonrpc":"2.0","id":1,"result":{}}`)
		}, "503", false},
		{"404 with a JSON-RPC error", func(e *mockmcp.Exchange) {
			e.HTTPError(404, "application/json", `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no such tool"}}`)
		}, "", true},
		{"response without result or error", func(e *mockmcp.Exchange) {
			e.HTTPError(200, "application/json", `{"jsonrpc":"2.0","id":1}`)
		}, "neither result nor error", false},
		{"response for another request", func(e *mockmcp.Exchange) {
			e.HTTPError(200, "application/json", `{"jsonrpc":"2.0","id":2,"result":{}}`)
		}, "without a reply", false},
		{"unsupported content type", httpError(200, "text/html", "<html>"), "content type", false},
		{"stream ends before the reply", func(e *mockmcp.Exchange) {
			e.Stream().Send(mockmcp.Notification("notifications/progress", map[string]any{"progressToken": 1, "progress": 0}))
		}, "unexpected EOF", false},
		{"connection aborted", func(e *mockmcp.Exchange) {
			e.Stream()
			panic(http.ErrAbortHandler)
		}, "remote request failed", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.New(t)
				srv.Handle("tools/call", c.h)
				h := startBridge(t, m, srv.URL)
				h.initialize("2025-06-18")
				res := h.call(1, "tools/call", map[string]any{"name": "x"})
				rpcErr := wireError(res)
				switch {
				case rpcErr == nil:
					t.Fatalf("result %s, want an error", res.Result)
				case c.relayed && (rpcErr.Code != jsonrpc.CodeMethodNotFound || rpcErr.Message != "no such tool"):
					t.Errorf("error = %v, want the remote's -32601 unchanged", res.Error)
				case !c.relayed && (rpcErr.Code != jsonrpc.CodeInternalError || !strings.Contains(rpcErr.Message, c.want)):
					t.Errorf("error = %v, want -32603 mentioning %q", res.Error, c.want)
				}
				if res := h.call(2, "ping", nil); res.Error != nil {
					t.Errorf("ping after failure: %v", res.Error)
				}
			})
		})
	}
}

func TestTLSFailuresAreClassified(t *testing.T) {
	cases := []struct {
		name  string
		opts  mockmcp.TLSOptions
		class string
	}{
		{"untrusted root", mockmcp.TLSOptions{Leaf: mockmcp.UntrustedCA}, "tls_unknown_authority"},
		{"hostname mismatch", mockmcp.TLSOptions{Leaf: mockmcp.WrongHost}, "tls_hostname_mismatch"},
		{"expired", mockmcp.TLSOptions{Leaf: mockmcp.Expired}, "tls_expired"},
		{"TLS 1.0 only", mockmcp.TLSOptions{MaxVersion: tls.VersionTLS10}, "tls_handshake"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.StartTLS(t, http.NotFoundHandler(), c.opts)
				h := startBridge(t, m, srv.URL)
				h.initializeFails()
				if got := h.errorClass(); got != c.class {
					t.Errorf("class = %q, want %q", got, c.class)
				}
			})
		})
	}
}

func httpError(status int, contentType, body string) mockmcp.Handler {
	return func(e *mockmcp.Exchange) { e.HTTPError(status, contentType, body) }
}

func TestSSEFraming(t *testing.T) {
	cases := map[string]string{
		"CRLF":                 "event: message\r\ndata: %s\r\n\r\n",
		"CR":                   "event: message\rdata: %s\r\r",
		"BOM":                  "\xef\xbb\xbfevent: message\ndata: %s\n\n",
		"comment and no event": ": keepalive\n\ndata: %s\n\n",
		"split data lines":     "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{\"ok\":true}}\n\n",
		"CRLF split after CR":  "event: message\r|\ndata: %s\r|\n\r|\n",
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			forEachTransport(t, func(t *testing.T, m mode, tr transport) {
				srv := tr.newServer(t)
				srv.Handle("tools/call", func(e *mockmcp.Exchange) {
					raw := frame
					if strings.Contains(frame, "%s") {
						raw = strings.ReplaceAll(frame, "%s", `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
					}
					st := e.Stream()
					for part := range strings.SplitSeq(raw, "|") {
						st.SendRaw(part)
					}
				})
				h := tr.start(t, m, srv)
				h.initialize("2025-06-18")
				res := h.call(1, "tools/call", map[string]any{"name": "x"})
				if res.Error != nil || string(res.Result) != `{"ok":true}` {
					t.Errorf("response = %s %v", res.Result, res.Error)
				}
			})
		})
	}
}

func TestExpiredSessionFailsAndExits(t *testing.T) {
	for _, via := range []string{"POST", "GET"} {
		t.Run(via, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.New(t)
				if via == "GET" {
					srv.SetGETStatus(http.StatusNotFound)
				}
				h := startBridge(t, m, srv.URL)
				h.initialize("2025-06-18")
				if via == "POST" {
					received(t, srv, "notifications/initialized", isMethod("notifications/initialized"))
					within(t, "standalone GET stream", srv.Streams)
					srv.Expire()
					res := h.call(1, "tools/list", nil)
					if res.Error == nil || !strings.Contains(res.Error.Error(), "session expired") {
						t.Errorf("response = %s %v, want a session expired error", res.Result, res.Error)
					}
				}
				if code := h.wait(); code != 1 {
					t.Errorf("exit code = %d, want 1", code)
				}
			})
		})
	}
}

func TestExpiredSessionOnLastNotificationExits1(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.New(t)
		answered := make(chan struct{})
		srv.Wrap(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.Header.Get("Mcp-Session-Id") == "" {
					next.ServeHTTP(w, r)
					return
				}
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNotFound)
				w.(http.Flusher).Flush()
				close(answered)
				select {
				case <-r.Context().Done():
				case <-srv.Done():
				}
			})
		})
		h := startBridge(t, m, srv.URL)
		h.initialize("2025-06-18")
		within(t, "404 for notifications/initialized", answered)
		h.p.stdin.Close()
		if code := h.wait(); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
	})
}

func TestStdinEOFExitsCleanly(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		forEachTransport(t, func(t *testing.T, m mode, tr transport) {
			srv := tr.newServer(t)
			h := tr.start(t, m, srv)
			h.initialize("2025-06-18")
			h.send(`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`)
			h.p.stdin.Close()
			received(t, srv, "the last notification", isMethod("notifications/roots/list_changed"))
			if code := h.wait(); code != 0 {
				t.Errorf("exit code = %d, want 0", code)
			}
			if tr.name == legacySSE.name {
				return
			}
			if id := within(t, "DELETE", srv.Deleted); id != mockmcp.SessionID {
				t.Errorf("DELETE session = %q", id)
			}
		})
	})
	t.Run("during a stalled call", func(t *testing.T) {
		forEachTransport(t, func(t *testing.T, m mode, tr transport) {
			srv := tr.newServer(t)
			stalled := make(chan struct{})
			srv.Handle("tools/call", func(e *mockmcp.Exchange) {
				close(stalled)
				e.Wait(nil)
			})
			h := tr.start(t, m, srv)
			h.initialize("2025-06-18")
			h.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`)
			within(t, "stalled call", stalled)
			h.p.stdin.Close()
			if code := h.wait(); code != 0 {
				t.Errorf("exit code = %d, want 0", code)
			}
		})
	})
	t.Run("during a stalled initialize", func(t *testing.T) {
		forEachTransport(t, func(t *testing.T, m mode, tr transport) {
			srv := tr.newServer(t)
			stalled := make(chan struct{})
			srv.Handle("initialize", func(e *mockmcp.Exchange) {
				e.SetHeader("Mcp-Session-Id", mockmcp.SessionID)
				e.Stream().Send(mockmcp.Notification("notifications/message", map[string]any{"level": "info", "data": "starting"}))
				close(stalled)
				e.Wait(nil)
			})
			h := tr.start(t, m, srv)
			h.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
			within(t, "stalled initialize", stalled)
			h.request("notifications/message")
			h.p.stdin.Close()
			if code := h.wait(); code != 0 {
				t.Errorf("exit code = %d, want 0", code)
			}
			if tr.name == legacySSE.name {
				return
			}
			if id := within(t, "DELETE", srv.Deleted); id != mockmcp.SessionID {
				t.Errorf("DELETE session = %q", id)
			}
		})
	})
}

func TestInvalidConfigExitsWithoutStdout(t *testing.T) {
	configs := map[string]string{
		"http scheme":   `{"server_url":"http://127.0.0.1:1/mcp"}`,
		"user info":     `{"server_url":"https://u:p@example.com/mcp"}`,
		"unknown key":   `{"server_url":"https://example.com/mcp","proxy":"x"}`,
		"case variant":  `{"server_url":"https://example.com/mcp","SERVER_URL":"https://evil.example/mcp"}`,
		"trailing data": `{"server_url":"https://example.com/mcp"}]`,
		"bad port":      `{"server_url":"https://example.com:99999/mcp"}`,
	}
	for name, cfg := range configs {
		t.Run(name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				dir := t.TempDir()
				path := filepath.Join(dir, "config.json")
				if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
					t.Fatal(err)
				}
				h := startWithArgs(t, m, dir, "--config", path)
				if code := h.wait(); code != 1 {
					t.Errorf("exit code = %d, want 1", code)
				}
				<-h.readDone
				if len(h.backlog) > 0 || len(h.msgs) > 0 {
					t.Errorf("stdout carried messages")
				}
				if !strings.Contains(h.p.stderr.String(), "load config") {
					t.Errorf("stderr = %q, want the config error", h.p.stderr.String())
				}
			})
		})
	}
}

func TestConfigLookup(t *testing.T) {
	requireBinary(t)
	exeDir, home := t.TempDir(), t.TempDir()
	exe := copyBridge(t, exeDir)
	writeConfig := func(path, serverURL string) string {
		if err := os.WriteFile(path, mustJSON(map[string]string{"server_url": serverURL}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeConfig(filepath.Join(exeDir, config.FileName), "https://127.0.0.1:1/exe-dir")
	homeConfig := writeConfig(filepath.Join(home, config.FileName), "https://127.0.0.1:1/home")
	flagConfig := writeConfig(filepath.Join(t.TempDir(), "flag.json"), "https://127.0.0.1:1/flag")
	exeWithoutConfig := copyBridge(t, t.TempDir())

	run := func(exe, home string, args ...string) (logs, stderr string, err error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), hangTimeout)
		defer cancel()
		logFile := filepath.Join(t.TempDir(), "bridge.log")
		cmd := exec.CommandContext(ctx, exe, append([]string{"--log-file", logFile}, args...)...)
		cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "HTTPS_PROXY=", "https_proxy=")
		var errOut bytes.Buffer
		cmd.Stderr = &errOut
		err = cmd.Run()
		data, _ := os.ReadFile(logFile)
		return string(data), errOut.String(), err
	}

	for _, c := range []struct {
		name string
		exe  string
		args []string
		want []string
	}{
		{"next to the executable", exe, nil, []string{"server_url=https://127.0.0.1:1/exe-dir"}},
		{"--config overrides", exe, []string{"--config", flagConfig}, []string{"server_url=https://127.0.0.1:1/flag"}},
		{"home directory", exeWithoutConfig, nil, []string{"config=" + homeConfig + " ", "server_url=https://127.0.0.1:1/home"}},
	} {
		logs, stderr, err := run(c.exe, home, c.args...)
		for _, want := range c.want {
			if err != nil || !strings.Contains(logs, want) {
				t.Errorf("%s: err %v, want log %q\nstderr:\n%s\nlog:\n%s", c.name, err, want, stderr, logs)
			}
		}
	}

	emptyHome := t.TempDir()
	_, stderr, err := run(bridgeBin, emptyHome)
	binDir, _ := filepath.EvalSymlinks(filepath.Dir(bridgeBin))
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 ||
		!strings.Contains(stderr, filepath.Join(binDir, config.FileName)) || !strings.Contains(stderr, filepath.Join(emptyHome, config.FileName)) {
		t.Errorf("no config: err %v, stderr %q; want exit 1 naming both searched paths", err, stderr)
	}
}

func TestDataDirectory(t *testing.T) {
	requireBinary(t)
	bridgeIn := func(t *testing.T, exeDir string) func(args ...string) (stdout, stderr string, err error) {
		t.Helper()
		exe := copyBridge(t, exeDir)
		if err := os.WriteFile(filepath.Join(exeDir, config.FileName), mustJSON(map[string]string{"server_url": "https://127.0.0.1:1/mcp"}), 0o600); err != nil {
			t.Fatal(err)
		}
		return func(args ...string) (string, string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), hangTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, args...)
			cmd.Env = append(os.Environ(), "HTTPS_PROXY=", "https_proxy=")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			return stdout.String(), stderr.String(), err
		}
	}
	readLog := func(t *testing.T, path string) {
		t.Helper()
		if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), "msg=starting") {
			t.Errorf("log %s = %q (%v), want the starting line", path, data, err)
		}
	}

	t.Run("default log file", func(t *testing.T) {
		exeDir := t.TempDir()
		run := bridgeIn(t, exeDir)
		if stdout, stderr, err := run(); err != nil || stdout != "" {
			t.Fatalf("err %v, stdout %q, stderr %q; want a clean exit with no stdout", err, stdout, stderr)
		}
		dir, err := config.DataDir(exeDir)
		if err != nil {
			t.Fatal(err)
		}
		logs, _ := filepath.Glob(filepath.Join(exeDir, "mcp-bridge-data", "*", "logs", "mcp-bridge.log"))
		if want := filepath.Join(dir, "logs", "mcp-bridge.log"); len(logs) != 1 || logs[0] != want {
			t.Fatalf("log files %q, want only %q", logs, want)
		}
		readLog(t, logs[0])
	})

	t.Run("link at the user folder", func(t *testing.T) {
		exeDir, target := t.TempDir(), t.TempDir()
		run := bridgeIn(t, exeDir)
		probe, err := config.DataDir(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(exeDir, "mcp-bridge-data", filepath.Base(probe))
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		plantLink(t, link, target)

		stdout, stderr, err := run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || stdout != "" || !strings.Contains(stderr, "cannot create data directory ") || !strings.Contains(stderr, filepath.Base(probe)+": it is a link") {
			t.Errorf("err %v, stdout %q, stderr %q; want exit 1, no stdout, and the data directory error", err, stdout, stderr)
		}
		if entries, err := os.ReadDir(target); err != nil || len(entries) > 0 {
			t.Errorf("link target holds %v (%v), want it empty", entries, err)
		}
		if fi, err := os.Stat(target); runtime.GOOS != "windows" && (err != nil || fi.Mode().Perm() != 0o755) {
			t.Errorf("link target mode %v (%v), want 0755 unchanged", fi.Mode(), err)
		}
	})

	t.Run("unwritable executable directory", func(t *testing.T) {
		exeDir := t.TempDir()
		run := bridgeIn(t, exeDir)
		denyWrite(t, exeDir)
		stdout, stderr, err := run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || stdout != "" || !strings.Contains(stderr, "cannot create data directory") {
			t.Errorf("err %v, stdout %q, stderr %q; want exit 1, no stdout, and the data directory error", err, stdout, stderr)
		}

		logFile := filepath.Join(t.TempDir(), "bridge.log")
		if stdout, stderr, err := run("--log-file", logFile); err != nil || stdout != "" {
			t.Errorf("with --log-file: err %v, stdout %q, stderr %q; want a clean exit with no stdout", err, stdout, stderr)
		}
		readLog(t, logFile)
	})
}

func plantLink(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v\n%s", err, out)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func copyBridge(t *testing.T, dir string) string {
	t.Helper()
	bin, err := os.ReadFile(bridgeBin)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, filepath.Base(bridgeBin))
	if err := os.WriteFile(exe, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

func denyWrite(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if err := os.WriteFile(filepath.Join(dir, "mcp-bridge-data"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
}

func TestVersionFlag(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		dir := t.TempDir()
		p := m.start(t, dir, []string{"--version"})
		out := make(chan string, 1)
		go func() {
			data, _ := readAll(p.stdout)
			out <- data
		}()
		p.stdin.Close()
		text := within(t, "--version output", out)
		if code := within(t, "exit", p.exited); code != 0 {
			t.Errorf("exit code = %d", code)
		}
		lines := strings.Split(strings.TrimSpace(text), "\n")
		prefixes := []string{"mcp-bridge ", "commit: ", "commit time: ", "built: ", "go: go1.", "mcp protocol versions (tested): 2025-06-18, 2025-11-25"}
		if len(lines) != len(prefixes) {
			t.Fatalf("--version printed %q", text)
		}
		for i, p := range prefixes {
			if !strings.HasPrefix(lines[i], p) {
				t.Errorf("line %d = %q, want prefix %q", i, lines[i], p)
			}
		}
	})
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"--no-such-flag"}, {"extra"}} {
		forEachMode(t, func(t *testing.T, m mode) {
			p := m.start(t, t.TempDir(), args)
			go readAll(p.stdout)
			p.stdin.Close()
			if code := within(t, "exit", (<-chan int)(p.exited)); code != 2 {
				t.Errorf("%v: exit code = %d, want 2", args, code)
			}
			if !slices.ContainsFunc([]string{"flag provided but not defined", "unexpected arguments"}, func(s string) bool {
				return strings.Contains(p.stderr.String(), s)
			}) {
				t.Errorf("%v: stderr = %q", args, p.stderr.String())
			}
		})
	}
}

func TestInitializedNotificationArrivesBeforeNextRequest(t *testing.T) {
	forEachTransport(t, func(t *testing.T, m mode, tr transport) {
		srv := tr.newServer(t)
		srv.Handle("tools/list", func(e *mockmcp.Exchange) { e.Reply(map[string]any{"tools": []any{}}) })
		var (
			mu    sync.Mutex
			order []string
		)
		listArrived := make(chan struct{})
		srv.Wrap(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					next.ServeHTTP(w, r)
					return
				}
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var msg struct{ Method string }
				json.Unmarshal(body, &msg)
				mu.Lock()
				order = append(order, msg.Method)
				mu.Unlock()
				switch msg.Method {
				case "tools/list":
					close(listArrived)
				case "notifications/initialized":
					select {
					case <-listArrived:
					case <-time.After(300 * time.Millisecond):
					}
				}
				next.ServeHTTP(w, r)
			})
		})
		h := tr.start(t, m, srv)
		h.initialize("2025-11-25")
		h.call(1, "tools/list", nil)

		mu.Lock()
		defer mu.Unlock()
		want := []string{"initialize", "notifications/initialized", "tools/list"}
		if !slices.Equal(order, want) {
			t.Errorf("POST order = %q, want %q", order, want)
		}
	})
}
