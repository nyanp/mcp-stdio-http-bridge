package bridge

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

const cookieServer = "https://mcp.example.test/mcp"

// cookieRecorder answers every request with the cookies the test told it to
// set, and keeps the Cookie header of the request it last saw.
type cookieRecorder struct {
	set  []string
	last string
}

func (rec *cookieRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	rec.last = req.Header.Get("Cookie")
	header := http.Header{}
	for _, c := range rec.set {
		header.Add("Set-Cookie", c)
	}
	rec.set = nil
	return &http.Response{StatusCode: http.StatusOK, Header: header, Body: http.NoBody, Request: req}, nil
}

func cookieClient(t *testing.T, log *slog.Logger) (*http.Client, *cookieRecorder) {
	t.Helper()
	u, err := url.Parse(cookieServer)
	if err != nil {
		t.Fatal(err)
	}
	rec := &cookieRecorder{}
	return WithCookies(&http.Client{Transport: rec}, u, log), rec
}

// exchange sends a GET to rawURL, has the server answer with setCookies, and
// returns the Cookie header the request carried.
func exchange(t *testing.T, c *http.Client, rec *cookieRecorder, rawURL string, setCookies ...string) string {
	t.Helper()
	rec.set = setCookies
	resp, err := c.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return rec.last
}

func TestCookiesGoBackToTheOriginThatSetThem(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	future := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	cases := []struct {
		name    string
		setAt   string
		set     []string
		request string
		want    string
	}{
		{"same origin and path", cookieServer, []string{"lb=node-1"}, cookieServer, "lb=node-1"},
		{"the default path covers the directory of the request", "https://mcp.example.test/mcp/sse",
			[]string{"lb=node-1"}, "https://mcp.example.test/mcp/messages", "lb=node-1"},
		{"the default path stops at a sibling", "https://mcp.example.test/mcp/sse",
			[]string{"lb=node-1"}, "https://mcp.example.test/mcp-admin", ""},
		{"a path attribute narrows", cookieServer, []string{"lb=node-1; Path=/mcp/messages"}, cookieServer, ""},
		{"a path attribute covers a subpath", cookieServer,
			[]string{"lb=node-1; Path=/mcp"}, "https://mcp.example.test/mcp/messages", "lb=node-1"},
		{"domain is ignored on a sibling host", cookieServer,
			[]string{"lb=node-1; Domain=example.test; Path=/"}, "https://auth.example.test/oauth/token", ""},
		{"domain is ignored on the parent host", cookieServer,
			[]string{"lb=node-1; Domain=example.test; Path=/"}, "https://example.test/", ""},
		{"another port is another origin", cookieServer,
			[]string{"lb=node-1; Path=/"}, "https://mcp.example.test:8443/mcp", ""},
		{"an expiry in the past is a deletion", cookieServer, []string{"lb=node-1; Expires=" + past}, cookieServer, ""},
		{"an expiry in the future is kept", cookieServer, []string{"lb=node-1; Expires=" + future}, cookieServer, "lb=node-1"},
		{"max-age wins over expires", cookieServer, []string{"lb=node-1; Max-Age=600; Expires=" + past}, cookieServer, "lb=node-1"},
		{"max-age zero is a deletion", cookieServer, []string{"lb=node-1; Max-Age=0; Expires=" + future}, cookieServer, ""},
		{"the longest path comes first", cookieServer,
			[]string{"lb=shallow; Path=/", "lb=deep; Path=/mcp"}, cookieServer, "lb=deep; lb=shallow"},
		{"the same name and path is replaced", cookieServer, []string{"lb=old", "lb=new"}, cookieServer, "lb=new"},
		{"an empty name is discarded", cookieServer, []string{"=node-1"}, cookieServer, ""},
		{"every matching cookie is sent", cookieServer, []string{"a=1", "b=2"}, cookieServer, "a=1; b=2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, rec := cookieClient(t, nil)
			exchange(t, client, rec, c.setAt, c.set...)
			if got := exchange(t, client, rec, c.request); got != c.want {
				t.Errorf("Cookie header on %s = %q, want %q", c.request, got, c.want)
			}
		})
	}
}

func TestCookieHeaderFromTheCallerWins(t *testing.T) {
	client, rec := cookieClient(t, nil)
	exchange(t, client, rec, cookieServer, "lb=node-1")
	req, err := http.NewRequest(http.MethodGet, cookieServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "lb=chosen")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rec.last != "lb=chosen" {
		t.Errorf("Cookie header = %q, want the caller's", rec.last)
	}
}

func TestCookiesLeaveTheCallersRequestAlone(t *testing.T) {
	client, rec := cookieClient(t, nil)
	exchange(t, client, rec, cookieServer, "lb=node-1")
	req, err := http.NewRequest(http.MethodGet, cookieServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rec.last != "lb=node-1" {
		t.Errorf("Cookie header = %q, want the stored cookie", rec.last)
	}
	if got := req.Header.Get("Cookie"); got != "" {
		t.Errorf("the caller's request gained a Cookie header %q", got)
	}
}

func TestCookiesStopBeingSentAtTheirDeadline(t *testing.T) {
	client, rec := cookieClient(t, nil)
	now := time.Now()
	client.Transport.(*cookieTransport).store.now = func() time.Time { return now }

	exchange(t, client, rec, cookieServer, "lb=node-1; Max-Age=60")
	if got := exchange(t, client, rec, cookieServer); got != "lb=node-1" {
		t.Fatalf("Cookie header before the deadline = %q", got)
	}
	now = now.Add(61 * time.Second)
	if got := exchange(t, client, rec, cookieServer); got != "" {
		t.Errorf("Cookie header after the deadline = %q, want none", got)
	}
}

func TestCookieValuesAreNotLogged(t *testing.T) {
	const value = "node-1-secret"
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	client, rec := cookieClient(t, log)
	exchange(t, client, rec, cookieServer, "lb="+value)
	exchange(t, client, rec, cookieServer)
	if !strings.Contains(out.String(), "lb") || strings.Contains(out.String(), value) {
		t.Errorf("log = %q, want the cookie name and not its value", out.String())
	}
}

func TestCookiesKeepAnEmptyCookieHeader(t *testing.T) {
	client, rec := cookieClient(t, nil)
	exchange(t, client, rec, cookieServer, "lb=node-1; Path=/")

	req, err := http.NewRequest(http.MethodGet, cookieServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if rec.last != "" {
		t.Fatalf("explicitly empty Cookie was overwritten: got %q, want empty",
			rec.last)
	}
}

func TestCookiePathMatchesTheEscapedPath(t *testing.T) {
	client, rec := cookieClient(t, nil)
	exchange(t, client, rec, cookieServer, "lb=node-1; Path=/mcp")

	const encoded = "https://mcp.example.test/mcp%2Fadmin"

	if got := exchange(t, client, rec, encoded); got != "" {
		t.Fatalf("encoded slash expanded cookie scope: got %q, want no cookie",
			got)
	}

	const child = "https://mcp.example.test/mcp/admin"
	if got := exchange(t, client, rec, child); got != "lb=node-1" {
		t.Fatalf("literal child path got %q, want lb=node-1", got)
	}
}

func TestCookieHugeMaxAgeDoesNotExpire(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("requires a 64-bit int, as used on windows/amd64")
	}

	client, rec := cookieClient(t, nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	client.Transport.(*cookieTransport).store.now = func() time.Time {
		return now
	}

	exchange(t, client, rec, cookieServer,
		"lb=node-1; Path=/; Max-Age=10000000000")

	now = now.Add(time.Second)

	if got := exchange(t, client, rec, cookieServer); got != "lb=node-1" {
		t.Fatalf("positive Max-Age overflowed: got %q after one second, want lb=node-1",
			got)
	}
}

func TestCookieKeepsQuotes(t *testing.T) {
	const setCookie = `lb="node-1"; Path=/`
	const want = `lb="node-1"`

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	legacyRec := &cookieRecorder{}
	legacy := &http.Client{
		Transport: legacyRec,
		Jar:       jar,
	}

	exchange(t, legacy, legacyRec, cookieServer, setCookie)
	previous := exchange(t, legacy, legacyRec, cookieServer)
	if previous != want {
		t.Fatalf("legacy jar baseline got %q, want %q", previous, want)
	}

	client, rec := cookieClient(t, nil)
	exchange(t, client, rec, cookieServer, setCookie)
	got := exchange(t, client, rec, cookieServer)

	if got != previous {
		t.Fatalf("quoted cookie changed during replay: got %q, legacy jar sent %q",
			got, previous)
	}
}

func TestWithCookiesDropsAJar(t *testing.T) {
	server, err := url.Parse(cookieServer)
	if err != nil {
		t.Fatal(err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	rec := &cookieRecorder{}
	base := &http.Client{
		Transport: rec,
		Jar:       jar,
	}
	client := WithCookies(base, server, nil)

	exchange(t, client, rec, cookieServer, "lb=node-1; Path=/")

	if got := exchange(t, client, rec, cookieServer); got != "lb=node-1" {
		t.Fatalf("same-origin replay got %q, want lb=node-1", got)
	}

	const otherOrigin = "https://mcp.example.test:8443/oauth/token"
	if got := exchange(t, client, rec, otherOrigin); got != "" {
		t.Fatalf("existing jar bypassed origin isolation: got %q on another port",
			got)
	}
}
