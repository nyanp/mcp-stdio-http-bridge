package integration

import (
	"net/http"
	"testing"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

// TestStreamableKeepsTheSessionCookie covers a load balancer that pins the
// session to one node: it plants a cookie on the initialize response and
// refuses every request after that which does not carry it.
func TestStreamableKeepsTheSessionCookie(t *testing.T) {
	for _, config := range []string{"streamable-http", "auto"} {
		t.Run(config, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) {
				srv := mockmcp.New(t)
				srv.RequireCookie(mockmcp.StickyCookie())
				h := startBridge(t, m, srv.URL, config)
				h.initialize("2025-06-18")
				within(t, "standalone GET stream", srv.Streams)
				if res := h.call(1, "ping", nil); res.Error != nil {
					t.Errorf("ping: %v", res.Error)
				}
			})
		})
	}
}

// TestAutoCarriesTheCookieIntoLegacySSE covers the fallback: the balancer
// plants its cookie on the status that refuses Streamable HTTP, and the
// legacy event stream that follows has to carry it back.
func TestAutoCarriesTheCookieIntoLegacySSE(t *testing.T) {
	forEachMode(t, func(t *testing.T, m mode) {
		srv := mockmcp.NewLegacy(t)
		h := startBridge(t, m, srv.URL)
		h.initialize("2025-06-18")
		if res := h.call(1, "ping", nil); res.Error != nil {
			t.Errorf("ping: %v", res.Error)
		}
	})
}

// TestCookieStaysOffTheAuthorizationServer sets a cookie whose Domain covers
// the authorization server's host, which differs from the MCP server only by
// port. A browser would send it, because cookies ignore the port. mockoauth
// fails the test if any of its own endpoints receives one, and the MCP server
// refuses a request that lost it, so neither half can pass by doing nothing.
func TestCookieStaysOffTheAuthorizationServer(t *testing.T) {
	srv := mockmcp.New(t)
	srv.RequireCookie(&http.Cookie{Name: "lb", Value: "node-1", Domain: "127.0.0.1", Path: "/"})
	e := newAuthEnvFor(t, srv, nil)
	h := e.start()
	e.ready(h)
	e.as.ExpireAccessTokens()
	h.callOK(1, "ping")
	e.wantBrowsers(1)
	h.stop()
}
