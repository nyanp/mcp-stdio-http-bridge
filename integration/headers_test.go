package integration

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

// tenantHeader is a header a gateway might select a tenant by, and the
// environment variable its value comes from.
const (
	tenantHeader = "X-Tenant"
	tenantEnv    = "MCP_BRIDGE_TEST_TENANT"
	tenantValue  = "acme-1"
)

func TestConfiguredHeadersReachEveryRequest(t *testing.T) {
	t.Setenv(tenantEnv, "acme")
	for _, tr := range []transport{
		{"streamable-http", "streamable-http", mockmcp.New},
		{"auto", "", mockmcp.New},
		{"sse", "sse", mockmcp.NewLegacy},
	} {
		t.Run(tr.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := tr.newServer(t)
				fields := map[string]any{"headers": map[string]any{tenantHeader: "${" + tenantEnv + "}-1"}}
				if tr.config != "" {
					fields["transport"] = tr.config
				}
				h := startBridgeWith(t, m, srv.URL, fields)
				h.initialize("2025-06-18")
				if tr.name != "sse" {
					within(t, "standalone GET stream", srv.Streams)
				}
				h.callOK(1, "ping")
				h.stop()

				want := []string{http.MethodGet, http.MethodPost}
				if tr.name != "sse" {
					want = append(want, http.MethodDelete)
				}
				var methods []string
				for i, hd := range srv.Headers() {
					if got := hd.All.Get(tenantHeader); got != tenantValue {
						t.Errorf("%s request %d: %s = %q, want %q", hd.Method, i, tenantHeader, got, tenantValue)
					}
					if !slices.Contains(methods, hd.Method) {
						methods = append(methods, hd.Method)
					}
				}
				slices.Sort(methods)
				slices.Sort(want)
				if !slices.Equal(methods, want) {
					t.Errorf("request methods = %v, want %v", methods, want)
				}
				if logs := h.logText(); strings.Contains(logs, tenantValue) {
					t.Error("the log quotes a configured header value")
				} else if !strings.Contains(logs, tenantHeader) {
					t.Errorf("the debug log does not name the configured header")
				}
			})
		})
	}
}

// TestConfiguredCookieJoinsTheSessionCookie covers a legacy server behind a
// load balancer that pins the session: mockmcp answers 400 to a POST without
// the cookie it set on the event stream, so a configured Cookie that replaced
// the jar's would end the session.
func TestConfiguredCookieJoinsTheSessionCookie(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewLegacy(t)
		h := startBridgeWith(t, m, srv.URL, map[string]any{
			"transport": "sse",
			"headers":   map[string]any{"Cookie": "tenant=acme"},
		})
		h.initialize("2025-06-18")
		h.callOK(1, "ping")

		posted := false
		for _, hd := range srv.Headers() {
			cookies := hd.All.Values("Cookie")
			if len(cookies) != 1 {
				t.Errorf("%s request sent %d Cookie headers, want 1", hd.Method, len(cookies))
				continue
			}
			if !strings.Contains(cookies[0], "tenant=acme") {
				t.Errorf("%s request lost the configured cookie", hd.Method)
			}
			if hd.Method == http.MethodPost {
				posted = true
				if !strings.Contains(cookies[0], mockmcp.LegacyCookie) {
					t.Errorf("POST lost the session cookie: %d cookies", len(cookies))
				}
			}
		}
		if !posted {
			t.Error("no POST reached the server")
		}
	})
}

func TestConfiguredHeadersNeverReachTheAuthorizationServer(t *testing.T) {
	e := newAuthEnv(t, map[string]any{"headers": map[string]any{tenantHeader: tenantValue}})
	h := e.start()
	e.ready(h)
	h.callOK(1, "ping")

	elsewhere := 0
	for {
		select {
		case got := <-e.as.Requests:
			elsewhere++
			if got.Get(tenantHeader) != "" {
				t.Errorf("request %d to the authorization server or to metadata carried %s", elsewhere, tenantHeader)
			}
			continue
		default:
		}
		break
	}
	// Metadata, registration and the token endpoint at least, so the check
	// above is not vacuous.
	if elsewhere < 3 {
		t.Errorf("the sign-in made %d requests off the MCP endpoint, want at least 3", elsewhere)
	}
	if st := e.as.Stats(); st.Registrations != 1 || st.CodeExchanges != 1 {
		t.Errorf("stats = %+v, want one registration and one code exchange", st)
	}
	for _, hd := range e.mcp.Headers() {
		if got := hd.All.Get(tenantHeader); got != tenantValue {
			t.Errorf("%s request to the MCP server: %s = %q, want %q", hd.Method, tenantHeader, got, tenantValue)
		}
	}
}

// TestOAuthBearerReplacesConfiguredAuthorization pins the rule that a
// configured Authorization is what the bridge sends until a sign-in
// completes, and never after.
func TestOAuthBearerReplacesConfiguredAuthorization(t *testing.T) {
	const configured = "Bearer configured-and-refused"
	e := newAuthEnv(t, map[string]any{"headers": map[string]any{"Authorization": configured}})
	sent := make(chan string, 64)
	e.mcp.Wrap(func(next http.Handler) http.Handler {
		protected := e.as.Protect(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The MCP endpoint alone: the protected resource metadata next to
			// it is fetched without any credentials.
			if r.URL.Path == "/mcp" {
				select {
				case sent <- r.Header.Get("Authorization"):
				default:
				}
			}
			protected.ServeHTTP(w, r)
		})
	})
	h := e.start()
	e.ready(h)
	h.callOK(1, "ping")
	h.stop()
	e.wantBrowsers(1)

	first := within(t, "the first request to the MCP server", sent)
	if first != configured {
		t.Error("the first request did not carry the configured Authorization header")
	}
	signedIn := false
	for {
		select {
		case got := <-sent:
			if got == configured {
				continue
			}
			if !slices.Contains(e.as.Secrets(), strings.TrimPrefix(got, "Bearer ")) {
				t.Error("a request carried an Authorization header from neither the config nor the sign-in")
			}
			signedIn = true
			continue
		default:
		}
		break
	}
	if !signedIn {
		t.Error("no request carried the access token of the completed sign-in")
	}
	if logs := h.logText(); strings.Contains(logs, configured) {
		t.Error("the log quotes the configured Authorization header")
	}
}

func TestHeadersLowercaseAuthorizationIsReplacedBySignIn(t *testing.T) {
	const configured = "Bearer configured-and-refused"

	e := newAuthEnv(t, map[string]any{
		"headers": map[string]any{
			"authorization": configured,
		},
	})

	var mu sync.Mutex
	var requests [][]string

	e.mcp.Wrap(func(next http.Handler) http.Handler {
		protected := e.as.Protect(next)

		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/mcp" {
				values := slices.Clone(r.Header.Values("Authorization"))

				mu.Lock()
				requests = append(requests, values)
				mu.Unlock()

				// Let authentication complete independently of
				// the order of duplicate Authorization fields.
				for _, value := range values {
					if value != configured {
						r.Header.Set("Authorization", value)
						break
					}
				}
			}
			protected.ServeHTTP(w, r)
		})
	})

	h := e.start()
	e.ready(h)
	h.callOK(1, "ping")
	h.stop()
	e.wantBrowsers(1)

	mu.Lock()
	defer mu.Unlock()

	if len(requests) < 2 {
		t.Fatalf("observed %d MCP requests, want at least 2", len(requests))
	}
	if !slices.Equal(requests[0], []string{configured}) {
		t.Fatal("initial request did not carry the configured Authorization")
	}

	signedIn := false
	for i, values := range requests {
		for _, value := range values {
			if value != configured {
				signedIn = true
			}
		}

		if signedIn && slices.Contains(values, configured) {
			t.Fatalf(
				"MCP request %d retained configured Authorization after OAuth sign-in; got %d Authorization values, want 1",
				i, len(values),
			)
		}
	}

	if !signedIn {
		t.Fatal("no OAuth bearer was observed")
	}
}

func TestHeadersLowercaseUserAgentReplacesTheDefault(t *testing.T) {
	const configured = "BridgeConformanceTest/1.0"

	srv := mockmcp.New(t)
	m := mode{
		name:   "inprocess",
		caFile: true,
		start:  startInProcess,
	}

	h := startBridgeWith(t, m, srv.URL, map[string]any{
		"transport": "streamable-http",
		"headers": map[string]any{
			"user-agent": configured,
		},
	})

	h.initialize("2025-06-18")
	within(t, "standalone GET stream", srv.Streams)
	h.callOK(1, "ping")
	h.stop()

	requests := srv.Headers()
	if len(requests) == 0 {
		t.Fatal("no MCP requests observed")
	}

	for i, hd := range requests {
		got := hd.All.Values("User-Agent")
		if !slices.Equal(got, []string{configured}) {
			t.Errorf(
				"%s request %d: User-Agent = %q, want exactly [%q]",
				hd.Method, i, got, configured,
			)
		}
	}
}
