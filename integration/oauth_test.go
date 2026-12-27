package integration

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockoauth"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/tokenstore"
)

type authEnv struct {
	t       *testing.T
	mcp     *mockmcp.Server
	as      *mockoauth.Server
	dir     string
	cfg     string
	authDir string
	browser *browser
}

func newAuthEnv(t *testing.T, config map[string]string) *authEnv {
	t.Helper()
	return newAuthEnvFor(t, mockmcp.New(t), config)
}

func newAuthEnvFor(t *testing.T, srv *mockmcp.Server, config map[string]string) *authEnv {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(mockmcp.CAPEM())
	return newAuthEnvWith(t, srv, mockoauth.New(t, srv.URL), &tls.Config{RootCAs: roots}, config)
}

// newAuthEnvWith is newAuthEnvFor with an authorization server the caller
// built, and the TLS config of the browser standing in for the user's.
func newAuthEnvWith(t *testing.T, srv *mockmcp.Server, as *mockoauth.Server, browserTLS *tls.Config, config map[string]string) *authEnv {
	t.Helper()
	srv.Wrap(as.Protect)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), mockmcp.CAPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{"server_url": srv.URL, "ca_file": "ca.pem"}
	for k, v := range config {
		fields[k] = v
	}
	cfg := filepath.Join(dir, "config.json")
	data, _ := json.Marshal(fields)
	if err := os.WriteFile(cfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return &authEnv{
		t: t, mcp: srv, as: as, dir: dir, cfg: cfg,
		authDir: filepath.Join(dir, "auth"),
		browser: newBrowser(t, browserTLS),
	}
}

func (e *authEnv) start(args ...string) *host {
	e.t.Helper()
	m := mode{name: "inprocess", start: func(_ *testing.T, _ string, args []string) *process {
		return runApp(args, app.IO{OpenBrowser: e.browser.open, AuthDir: e.authDir})
	}}
	return startWithArgs(e.t, m, e.dir, append([]string{"--config", e.cfg}, args...)...)
}

func (e *authEnv) ready(h *host) {
	e.t.Helper()
	h.initialize("2025-06-18")
	within(e.t, "standalone GET stream", e.mcp.Streams)
	received(e.t, e.mcp, "notifications/initialized", isMethod("notifications/initialized"))
	for {
		select {
		case <-e.as.Unauthorized:
		default:
			return
		}
	}
}

func (e *authEnv) wantBrowsers(n int) []url.Values {
	e.t.Helper()
	opened := e.browser.opened()
	if len(opened) != n {
		e.t.Fatalf("browser opened %d times, want %d", len(opened), n)
	}
	var queries []url.Values
	for _, raw := range opened {
		u, err := url.Parse(raw)
		if err != nil {
			e.t.Fatal(err)
		}
		if got := u.Scheme + "://" + u.Host + u.Path; got != e.as.Issuer+"/authorize" {
			e.t.Errorf("browser opened %s, want the authorization endpoint", got)
		}
		queries = append(queries, u.Query())
	}
	return queries
}

func (h *host) stop() {
	h.t.Helper()
	h.p.stdin.Close()
	if code := h.wait(); code != 0 {
		h.t.Errorf("exit code = %d, want 0", code)
	}
}

func (h *host) callOK(id any, method string) {
	h.t.Helper()
	if res := h.call(id, method, nil); res.Error != nil {
		h.t.Fatalf("%s: %v", method, res.Error)
	}
}

func (h *host) callErr(id any, method string, params any, want ...string) {
	h.t.Helper()
	res := h.call(id, method, params)
	rpcErr := wireError(res)
	if rpcErr == nil {
		h.t.Fatalf("%s succeeded, want an error", method)
	}
	for _, w := range want {
		if !strings.Contains(rpcErr.Message, w) {
			h.t.Errorf("%s error = %q, want it to mention %q", method, rpcErr.Message, w)
		}
	}
}

func initParams() map[string]any {
	return map[string]any{
		"protocolVersion": "2025-06-18",
		"clientInfo":      map[string]any{"name": "claude-ai", "version": "0.1.0"},
		"capabilities":    map[string]any{},
	}
}

type browser struct {
	client *http.Client
	done   chan struct{}
	wg     sync.WaitGroup

	attempts chan string

	mu     sync.Mutex
	urls   []string
	hold   chan struct{}
	refuse error
}

func newBrowser(t *testing.T, cfg *tls.Config) *browser {
	b := &browser{
		client: &http.Client{
			Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		done:     make(chan struct{}),
		attempts: make(chan string, 16),
	}
	t.Cleanup(func() {
		close(b.done)
		b.wg.Wait()
	})
	return b
}

func (b *browser) open(rawURL string) error {
	b.mu.Lock()
	b.urls = append(b.urls, rawURL)
	hold, refuse := b.hold, b.refuse
	b.mu.Unlock()
	select {
	case b.attempts <- rawURL:
	default:
	}
	if refuse != nil {
		return refuse
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		if hold != nil {
			select {
			case <-hold:
			case <-b.done:
				return
			}
		}
		b.visit(rawURL)
	}()
	return nil
}

// visit is what the user does with the URL: fetch it and follow the one
// redirect back to the bridge's callback.
func (b *browser) visit(rawURL string) {
	resp, err := b.client.Get(rawURL)
	if err != nil {
		return
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "" {
		if resp, err := b.client.Get(loc); err == nil {
			resp.Body.Close()
		}
	}
}

// refuseToOpen makes open fail as ShellExecute does on a host with no usable
// default browser, leaving the URL for the user to open by hand.
func (b *browser) refuseToOpen(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refuse = err
}

func (b *browser) holdNext() (release func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hold = make(chan struct{})
	return sync.OnceFunc(func() { close(b.hold) })
}

func (b *browser) opened() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.urls...)
}

func TestOAuthFirstSignIn(t *testing.T) {
	for _, wellKnown := range []bool{false, true} {
		t.Run(fmt.Sprintf("well-known=%v", wellKnown), func(t *testing.T) {
			e := newAuthEnv(t, nil)
			if wellKnown {
				e.as.OmitResourceMetadataURL()
			}
			e.mcp.Handle("tools/call", func(ex *mockmcp.Exchange) { ex.Reply(map[string]any{"content": []any{}}) })
			h := e.start()
			e.ready(h)
			h.callOK(1, "tools/call")

			q := e.wantBrowsers(1)[0]
			raw := e.browser.opened()[0]
			if !strings.Contains(h.logText(), raw) {
				t.Errorf("the log does not hold the full authorization URL %q:\n%s", raw, h.logText())
			}
			if got := signInURL(t, h.p.stderr.String()); got != raw {
				t.Errorf("stderr offers %q, want the full authorization URL %q", got, raw)
			}
			for k, want := range map[string]string{
				"response_type":         "code",
				"code_challenge_method": "S256",
				"resource":              e.mcp.URL,
				"scope":                 "mcp:tools offline_access",
				"prompt":                "consent",
			} {
				if got := q.Get(k); got != want {
					t.Errorf("authorize %s = %q, want %q", k, got, want)
				}
			}
			if r := q.Get("redirect_uri"); !strings.HasPrefix(r, "http://127.0.0.1:") || !strings.HasSuffix(r, "/oauth/callback") {
				t.Errorf("redirect_uri = %q, want http://127.0.0.1:{port}/oauth/callback", r)
			}
			if st := e.as.Stats(); st.Registrations != 1 || st.CodeExchanges != 1 {
				t.Errorf("stats = %+v, want one registration and one code exchange", st)
			}
		})
	}
}

func TestOAuthReconnectsWithSavedToken(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	h.initialize("2025-06-18")
	h.stop()
	before := e.as.Stats()

	h = e.start()
	h.initialize("2025-06-18")
	h.callOK(1, "ping")
	e.wantBrowsers(1)
	if after := e.as.Stats(); after != before {
		t.Errorf("stats after reconnect = %+v, want unchanged %+v", after, before)
	}
}

func TestOAuthRefreshesExpiredAccessToken(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	e.ready(h)
	e.as.ExpireAccessTokens()
	h.callOK(1, "ping")
	e.wantBrowsers(1)
	if st := e.as.Stats(); st.Refreshes != 1 {
		t.Errorf("refreshes = %d, want 1", st.Refreshes)
	}
}

func TestOAuthRefreshesBeforeExpiry(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.as.SetTokenLifetime(30 * time.Second)
	h := e.start()
	e.ready(h)
	before := e.as.Stats()
	h.callOK(1, "ping")
	after := e.as.Stats()
	if after.Refreshes <= before.Refreshes || after.Unauthorized != before.Unauthorized {
		t.Errorf("stats %+v -> %+v, want a refresh and no 401", before, after)
	}
}

func TestOAuthRevokedRefreshTokenSignsInAgain(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	e.ready(h)
	e.as.RevokeAll()
	h.callOK(1, "ping")
	e.wantBrowsers(2)
	if st := e.as.Stats(); st.Refreshes != 1 || st.CodeExchanges != 2 {
		t.Errorf("stats = %+v, want one refused refresh, then a second code exchange", st)
	}
}

func TestOAuthFailedSignInIsNotRetried(t *testing.T) {
	cases := []struct {
		name string
		mode mockoauth.Mode
		args []string
		want string
	}{
		{"denied", mockoauth.Deny, nil, "access_denied"},
		{"timeout", mockoauth.Abandon, []string{"--auth-timeout", "300ms"}, "no sign-in within 300ms"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAuthEnv(t, nil)
			e.as.SetMode(c.mode)
			h := e.start(c.args...)
			h.callErr(0, "initialize", initParams(), "401", c.want, "restart the MCP server")
			e.as.SetMode(mockoauth.Approve)
			h.callErr(1, "initialize", initParams(), "restart the MCP server")
			e.wantBrowsers(1)
			h.stop()
		})
	}
}

var signInLine = regexp.MustCompile(`(?m)^mcp-bridge: to sign in, open this URL in your browser: (\S+)$`)

// signInURL returns the authorization URL the bridge offered on stderr, which
// Claude Desktop keeps in its own log for the MCP server.
func signInURL(t *testing.T, stderr string) string {
	t.Helper()
	m := signInLine.FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("stderr offers no sign-in URL:\n%s", stderr)
	}
	return m[1]
}

func TestOAuthBrowserThatCannotOpenKeepsWaiting(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.browser.refuseToOpen(errors.New("no default browser"))
	h := e.start()
	h.sendMsg(mockmcp.Request(0, "initialize", initParams()))

	tried := within(t, "a browser attempt", e.browser.attempts)
	offered := signInURL(t, h.p.stderr.String())
	if offered != tried {
		t.Fatalf("stderr offers %q, want the URL the bridge tried to open, %q", offered, tried)
	}
	if !strings.Contains(h.logText(), tried) {
		t.Fatalf("the log does not hold the authorization URL:\n%s", h.logText())
	}
	e.browser.visit(offered)
	if res := h.response(0); res.Error != nil {
		t.Fatalf("initialize after a sign-in the user opened by hand: %v", res.Error)
	}
	h.callOK(1, "ping")
	if logs := h.logText(); !strings.Contains(logs, `level=WARN msg="could not open the browser`) {
		t.Errorf("the log has no warning about the browser:\n%s", logs)
	}
	if !strings.Contains(h.p.stderr.String(), "could not open the browser (no default browser); open the URL above manually") {
		t.Errorf("stderr does not say to open the URL manually:\n%s", h.p.stderr.String())
	}
	h.stop()
}

func TestOAuthBrowserThatCannotOpenStillTimesOut(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.browser.refuseToOpen(errors.New("no default browser"))
	h := e.start("--auth-timeout", "300ms")
	h.callErr(0, "initialize", initParams(), "401", "no sign-in within 300ms", "restart the MCP server")
	h.callErr(1, "initialize", initParams(), "restart the MCP server")
	e.wantBrowsers(1)
	h.stop()
}

func TestOAuthSecurityFailuresStopTheBridge(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(*mockoauth.Server)
		browsers int
	}{
		{"wrong state", func(as *mockoauth.Server) { as.SetMode(mockoauth.WrongState) }, 1},
		{"wrong issuer in callback", func(as *mockoauth.Server) { as.SetMode(mockoauth.WrongIssuer) }, 1},
		{"missing issuer in callback", func(as *mockoauth.Server) { as.SetMode(mockoauth.MissingIssuer) }, 1},
		{"metadata for another issuer", func(as *mockoauth.Server) {
			as.EditMetadata(func(m map[string]any) { m["issuer"] = "https://other.example.com/oauth" })
		}, 0},
		{"metadata issuer with a slash added", func(as *mockoauth.Server) {
			as.EditMetadata(func(m map[string]any) { m["issuer"] = as.Issuer + "/" })
		}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAuthEnv(t, nil)
			c.setup(e.as)
			h := e.start()
			h.sendMsg(mockmcp.Request(0, "initialize", initParams()))
			if code := h.wait(); code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if !strings.Contains(h.p.stderr.String(), "security check failed") {
				t.Errorf("stderr = %q, want a security error", h.p.stderr.String())
			}
			e.wantBrowsers(c.browsers)
			if st := e.as.Stats(); c.browsers == 0 && (st.Registrations != 0 || st.Authorizations != 0) {
				t.Errorf("stats = %+v, want no registration or authorization", st)
			}
		})
	}
}

func TestOAuthSecurityFailureSurvivesStdinEOF(t *testing.T) {
	e := newAuthEnv(t, nil)
	opened := make(chan string, 1)
	m := mode{name: "inprocess", start: func(_ *testing.T, _ string, args []string) *process {
		return runApp(args, app.IO{AuthDir: e.authDir, OpenBrowser: func(u string) error { opened <- u; return nil }})
	}}
	h := startWithArgs(t, m, e.dir, "--config", e.cfg)
	h.sendMsg(mockmcp.Request(0, "initialize", initParams()))
	authURL, err := url.Parse(within(t, "browser", opened))
	if err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(authURL.Query().Get("redirect_uri"))
	if err != nil {
		t.Fatal(err)
	}
	// A half-sent request keeps the callback server shutting down for a
	// second after it rejects the callback, so stdin closes before the
	// sign-in returns.
	conn, err := net.Dial("tcp", callback.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
		t.Fatal(err)
	}
	callback.RawQuery = url.Values{"state": {"wrong"}, "code": {"unused"}}.Encode()
	resp, err := e.browser.client.Get(callback.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback status = %d, want 400", resp.StatusCode)
	}

	h.p.stdin.Close()
	if code := h.wait(); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(h.p.stderr.String(), "security check failed") {
		t.Errorf("stderr = %q, want a security error", h.p.stderr.String())
	}
}

func TestOAuthStepUpOnInsufficientScope(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	e.ready(h)
	e.as.RequireScope("mcp:admin")
	h.callOK(1, "ping")
	h.callOK(2, "ping")
	q := e.wantBrowsers(2)
	if got := q[1].Get("scope"); got != "mcp:tools offline_access mcp:admin" {
		t.Errorf("step-up scope = %q, want the granted scope plus mcp:admin", got)
	}
}

func TestOAuthStepUpRightAfterFirstSignIn(t *testing.T) {
	for _, tr := range []transport{streamableViaAuto, legacySSE} {
		t.Run(tr.name, func(t *testing.T) {
			e := newAuthEnvFor(t, tr.newServer(t), map[string]string{"transport": cmp.Or(tr.config, "auto")})
			e.as.RequireScope("mcp:admin")
			h := e.start()
			h.initialize("2025-06-18")
			h.callOK(1, "ping")
			q := e.wantBrowsers(2)
			if got := q[1].Get("scope"); got != "mcp:tools offline_access mcp:admin" {
				t.Errorf("step-up scope = %q, want the granted scope plus mcp:admin", got)
			}
			h.stop()
		})
	}
}

func TestOAuthRegistersAgainWhenClientIsRejected(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	e.ready(h)
	e.as.InvalidateClients()
	h.callOK(1, "ping")
	q := e.wantBrowsers(2)
	if q[0].Get("client_id") == q[1].Get("client_id") {
		t.Error("the second sign-in reused the rejected client")
	}
	if st := e.as.Stats(); st.Registrations != 2 {
		t.Errorf("registrations = %d, want 2", st.Registrations)
	}
}

func TestOAuthRegistersAgainForNewRedirectURI(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	h.initialize("2025-06-18")
	h.stop()
	first, _ := url.Parse(e.wantBrowsers(1)[0].Get("redirect_uri"))
	ln, err := net.Listen("tcp", first.Host)
	if err != nil {
		t.Skipf("cannot take the callback port %s: %v", first.Host, err)
	}
	defer ln.Close()

	e.as.RevokeAll()
	h = e.start()
	h.initialize("2025-06-18")
	second, _ := url.Parse(e.wantBrowsers(2)[1].Get("redirect_uri"))
	p1, _ := strconv.Atoi(first.Port())
	if p2, _ := strconv.Atoi(second.Port()); p2 != p1+1 {
		t.Errorf("second redirect port = %d, want %d", p2, p1+1)
	}
	if st := e.as.Stats(); st.Registrations != 2 {
		t.Errorf("registrations = %d, want 2", st.Registrations)
	}
}

func TestOAuthClientIDMetadataDocument(t *testing.T) {
	const doc = "https://example.com/mcp-bridge/client.json"
	for _, supported := range []bool{true, false} {
		t.Run(fmt.Sprintf("supported=%v", supported), func(t *testing.T) {
			e := newAuthEnv(t, map[string]string{"client_metadata_url": doc})
			e.as.EditMetadata(func(m map[string]any) { m["client_id_metadata_document_supported"] = supported })
			h := e.start()
			h.initialize("2025-06-18")
			q := e.wantBrowsers(1)[0]
			wantRegistrations := 0
			if !supported {
				wantRegistrations = 1
			}
			if got := q.Get("client_id") == doc; got != supported {
				t.Errorf("client_id = %q, want the metadata document URL: %v", q.Get("client_id"), supported)
			}
			if st := e.as.Stats(); st.Registrations != wantRegistrations || st.CodeExchanges != 1 {
				t.Errorf("stats = %+v, want %d registrations and one code exchange", st, wantRegistrations)
			}
		})
	}
}

func TestOAuthRejectsUnsafeMetadata(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*mockoauth.Server)
		want  string
	}{
		{"http token endpoint", func(as *mockoauth.Server) {
			as.EditMetadata(func(m map[string]any) { m["token_endpoint"] = "http://example.com/oauth/token" })
		}, "token_endpoint"},
		{"http authorization endpoint", func(as *mockoauth.Server) {
			as.EditMetadata(func(m map[string]any) { m["authorization_endpoint"] = "http://example.com/oauth/authorize" })
		}, "authorization_endpoint"},
		{"redirecting metadata", func(as *mockoauth.Server) { as.RedirectMetadata(true) }, "redirects are not allowed"},
		{"no S256", func(as *mockoauth.Server) {
			as.EditMetadata(func(m map[string]any) { m["code_challenge_methods_supported"] = []string{"plain"} })
		}, "S256"},
		{"no metadata", func(as *mockoauth.Server) { as.EditMetadata(func(m map[string]any) { clear(m) }) }, "no authorization server metadata"},
		{"no registration", func(as *mockoauth.Server) {
			as.EditMetadata(func(m map[string]any) { delete(m, "registration_endpoint") })
		}, "registration_endpoint"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAuthEnv(t, nil)
			c.setup(e.as)
			h := e.start()
			h.callErr(0, "initialize", initParams(), c.want)
			e.wantBrowsers(0)

			e.as.ResetMetadata()
			e.as.RedirectMetadata(false)
			if res := h.call(1, "initialize", initParams()); res.Error != nil {
				t.Fatalf("initialize after the server was fixed: %v", res.Error)
			}
			e.wantBrowsers(1)
		})
	}
}

func TestOAuthConcurrentRejectionsShareOneSignIn(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	e.ready(h)
	e.as.RevokeAll()
	release := e.browser.holdNext()
	defer release()
	const n = 5
	for i := range n {
		h.sendMsg(mockmcp.Request(10+i, "ping", nil))
	}
	for range n {
		within(t, "401", e.as.Unauthorized)
	}
	release()
	for i := range n {
		if res := h.response(10 + i); res.Error != nil {
			t.Errorf("ping %d: %v", 10+i, res.Error)
		}
	}
	e.wantBrowsers(2)
}

func TestOAuthRecoversUnauthorizedStream(t *testing.T) {
	e := newAuthEnv(t, nil)
	// Expire the token as the stream GET arrives. Expiring it any earlier lets
	// the notifications/initialized POST refresh first, and the GET then never
	// sees a 401.
	var expire sync.Once
	e.mcp.Wrap(func(next http.Handler) http.Handler {
		protected := e.as.Protect(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/mcp" {
				expire.Do(e.as.ExpireAccessTokens)
			}
			protected.ServeHTTP(w, r)
		})
	})
	h := e.start()
	h.initialize("2025-06-18")
	for {
		if within(t, "401 on the GET stream", e.as.Unauthorized) == http.MethodGet {
			break
		}
	}
	stream := within(t, "standalone GET stream", e.mcp.Streams)
	stream.Send(mockmcp.Notification("notifications/tools/list_changed", nil))
	h.request("notifications/tools/list_changed")
	e.wantBrowsers(1)
	if st := e.as.Stats(); st.Refreshes != 1 {
		t.Errorf("refreshes = %d, want 1", st.Refreshes)
	}
}

func TestOAuthShutdownOpensNoBrowser(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	e.ready(h)
	e.as.RevokeAll()
	h.stop()
	if m := within(t, "401 on DELETE", e.as.Unauthorized); m != http.MethodDelete {
		t.Errorf("401 for %s, want DELETE", m)
	}
	e.wantBrowsers(1)
}

func TestOAuthBadSavedSignInSignsInAgain(t *testing.T) {
	const content = "copied-record-content"
	for name, save := range map[string]func(e *authEnv) error{
		"undecryptable": func(e *authEnv) error {
			sum := sha256.Sum256([]byte(e.mcp.URL))
			if err := os.MkdirAll(e.authDir, 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(e.authDir, hex.EncodeToString(sum[:])), []byte(content), 0o600)
		},
		"unparsable": func(e *authEnv) error {
			return tokenstore.New(e.authDir).Save(e.mcp.URL, []byte(content))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAuthEnv(t, nil)
			if err := save(e); err != nil {
				t.Fatal(err)
			}
			h := e.start()
			h.initialize("2025-06-18")
			e.wantBrowsers(1)
			logs := h.logText()
			if !strings.Contains(logs, `level=INFO msg="ignoring a saved sign-in`) || strings.Contains(logs, "level=WARN") || strings.Contains(logs, content) {
				t.Errorf("want one INFO line about the ignored sign-in, no warning, and none of its content:\n%s", logs)
			}
		})
	}
}

func TestOAuthUnwritableAuthDir(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test user cannot write to")
	}
	e := newAuthEnv(t, nil)
	exeDir := filepath.Join(e.dir, "exe")
	if err := os.Mkdir(exeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(exeDir, 0o700) })
	e.authDir = filepath.Join(exeDir, "mcp-bridge-data", "1000", "auth")

	h := e.start()
	h.initialize("2025-06-18")
	h.callOK(1, "ping")
	h.stop()
	e.wantBrowsers(1)
	want := "create the sign-in directory: mkdir " + filepath.Join(exeDir, "mcp-bridge-data") + ": permission denied"
	if logs := h.logText(); !strings.Contains(logs, want) {
		t.Errorf("the log does not contain %q:\n%s", want, logs)
	}
}

func TestOAuthLogsNoSecrets(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.as.EditMetadata(func(m map[string]any) { m["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"} })
	h := e.start()
	e.ready(h)
	e.as.ExpireAccessTokens()
	h.callOK(1, "ping")
	e.as.RequireScope("mcp:admin")
	h.callOK(2, "ping")
	e.as.RevokeAll()
	h.callOK(3, "ping")
	h.stop()

	e.as.RevokeAll()
	e.as.SetMode(mockoauth.Deny)
	h = e.start()
	h.callErr(0, "initialize", initParams(), "access_denied")
	h.stop()

	e.wantBrowsers(4)
	logs, err := os.ReadFile(h.logFile)
	if err != nil {
		t.Fatal(err)
	}
	out := string(logs) + h.p.stderr.String()
	if !strings.Contains(out, "level=DEBUG") || !strings.Contains(out, "signed in") {
		t.Fatalf("the log lacks debug lines or sign-ins:\n%s", out)
	}
	secrets := e.as.Secrets()
	if len(secrets) < 15 {
		t.Fatalf("only %d secrets issued; the scenario did not run", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("the log or stderr contains the secret %q", s)
		}
	}
}

func TestOAuthErrorsNameURLsWithoutQuery(t *testing.T) {
	const secret = "oauth-query-secret"
	unreachable := func(t *testing.T) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
		return "https://" + l.Addr().String() + "/oauth?token=" + secret
	}
	failing := func(t *testing.T) string {
		srv := mockmcp.StartTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}), mockmcp.TLSOptions{})
		return srv.Origin + "/prm?token=" + secret
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, e *authEnv)
		want  string
	}{
		{"unreachable resource metadata", func(t *testing.T, e *authEnv) { e.challengeWith(unreachable(t)) }, "protected resource metadata"},
		{"failing resource metadata", func(t *testing.T, e *authEnv) { e.challengeWith(failing(t)) }, "HTTP 500"},
		{"unreachable registration endpoint", func(t *testing.T, e *authEnv) {
			e.as.EditMetadata(func(m map[string]any) { m["registration_endpoint"] = unreachable(t) })
		}, "client registration failed"},
		{"unreachable token endpoint", func(t *testing.T, e *authEnv) {
			e.as.EditMetadata(func(m map[string]any) { m["token_endpoint"] = unreachable(t) })
		}, "browser sign-in failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAuthEnv(t, nil)
			c.setup(t, e)
			h := e.start()
			res := h.call(0, "initialize", initParams())
			h.stop()
			if e := wireError(res); e == nil || !strings.Contains(e.Message, c.want) {
				t.Fatalf("initialize = %v, want an error mentioning %q", res.Error, c.want)
			}
			wantNoSecret(t, h, res, secret)
		})
	}
}

// challengeWith makes the MCP server answer every request with a 401 whose
// resource_metadata is u.
func (e *authEnv) challengeWith(u string) {
	e.mcp.Wrap(func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+u+`"`)
			w.WriteHeader(http.StatusUnauthorized)
		})
	})
}

func wantNoSecret(t *testing.T, h *host, res *jsonrpc.Response, secret string) {
	t.Helper()
	for where, text := range map[string]string{"log": h.logText(), "stderr": h.p.stderr.String(), "error response": fmt.Sprint(res.Error)} {
		if strings.Contains(text, secret) {
			t.Errorf("the %s shows a URL query:\n%s", where, text)
		}
	}
}

func TestResetAuth(t *testing.T) {
	e := newAuthEnv(t, nil)
	h := e.start()
	h.initialize("2025-06-18")
	h.stop()

	for _, want := range []string{"deleted the saved sign-in for " + e.mcp.URL, "no saved sign-in for " + e.mcp.URL} {
		stdout, stderr := &syncBuffer{}, &syncBuffer{}
		code := app.Run(context.Background(), []string{"--config", e.cfg, "--reset-auth"},
			app.IO{Stdout: nopCloser{stdout}, Stderr: stderr, AuthDir: e.authDir})
		if code != 0 || stdout.String() != "" || stderr.String() != "mcp-bridge: "+want+"\n" {
			t.Errorf("--reset-auth: exit %d, stdout %q, stderr %q; want 0, nothing, and %q", code, stdout.String(), stderr.String(), want)
		}
	}

	h = e.start()
	h.initialize("2025-06-18")
	e.wantBrowsers(2)
}

func TestSavedSignInIgnoresHostCase(t *testing.T) {
	srv := mockmcp.New(t)
	srv.URL = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	e := newAuthEnvFor(t, srv, nil)
	h := e.start()
	h.initialize("2025-06-18")
	h.stop()

	data := mustJSON(map[string]string{"server_url": strings.Replace(srv.URL, "localhost", "LocalHost", 1), "ca_file": "ca.pem"})
	if err := os.WriteFile(e.cfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	h = e.start()
	h.initialize("2025-06-18")
	h.stop()
	e.wantBrowsers(1)

	stderr := &syncBuffer{}
	code := app.Run(context.Background(), []string{"--config", e.cfg, "--reset-auth"}, app.IO{Stderr: stderr, AuthDir: e.authDir})
	if want := "mcp-bridge: deleted the saved sign-in for " + srv.URL + "\n"; code != 0 || stderr.String() != want {
		t.Errorf("--reset-auth: exit %d, stderr %q; want 0 and %q", code, stderr.String(), want)
	}
}

type nopCloser struct{ *syncBuffer }

func (nopCloser) Close() error { return nil }
