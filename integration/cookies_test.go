package integration

import (
	"net/http"
	"testing"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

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
