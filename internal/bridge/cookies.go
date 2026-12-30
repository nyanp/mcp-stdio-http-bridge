package bridge

import (
	"cmp"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// WithCookies returns a client that keeps the cookies server sets and sends
// them back to that origin alone. A Cookie header the caller already set
// wins. The cookies live in memory for as long as the bridge runs and never
// reach disk.
func WithCookies(base *http.Client, server *url.URL, log *slog.Logger) *http.Client {
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := *base
	c.Jar = nil
	c.Transport = &cookieTransport{base: rt, store: newCookieStore(origin(server), log)}
	return &c
}

type cookieTransport struct {
	base  http.RoundTripper
	store *cookieStore
}

func (t *cookieTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if origin(req.URL) != t.store.origin {
		return t.base.RoundTrip(req)
	}
	path := requestPath(req.URL)
	if caller := req.Header["Cookie"]; len(caller) == 0 || caller[0] != "" {
		if stored := t.store.header(path, req.Cookies()); stored != "" {
			req = req.Clone(req.Context())
			req.Header.Set("Cookie", strings.Join(append(slices.Clone(caller), stored), "; "))
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err == nil {
		t.store.capture(path, resp.Cookies())
	}
	return resp, err
}

func (t *cookieTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

type cookieStore struct {
	origin string
	log    *slog.Logger
	now    func() time.Time

	mu     sync.Mutex
	stored map[cookieKey]storedCookie
}

type cookieKey struct{ name, path string }

type storedCookie struct {
	value   string
	quoted  bool
	expires time.Time
}

func newCookieStore(origin string, log *slog.Logger) *cookieStore {
	return &cookieStore{origin: origin, log: log, now: time.Now, stored: map[cookieKey]storedCookie{}}
}

func (s *cookieStore) capture(path string, cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var names []string
	for _, c := range cookies {
		cookiePath := c.Path
		if !strings.HasPrefix(cookiePath, "/") {
			cookiePath = defaultCookiePath(path)
		}
		key := cookieKey{name: c.Name, path: cookiePath}
		expires, gone := expiry(c, now)
		if gone {
			delete(s.stored, key)
			continue
		}
		s.stored[key] = storedCookie{value: c.Value, quoted: c.Quoted, expires: expires}
		names = append(names, c.Name)
	}
	if len(names) > 0 {
		s.log.Debug("stored cookies set by the remote server", "names", names)
	}
}

// header returns the Cookie header value for a request to path, longest
// cookie path first as RFC 6265 5.4 asks, so a server that reads the first
// cookie of a name sees the one scoped most narrowly to the request.
func (s *cookieStore) header(path string, sent []*http.Cookie) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var keys []cookieKey
	for k, c := range s.stored {
		switch {
		case !c.expires.IsZero() && !c.expires.After(now):
			delete(s.stored, k)
		case pathMatches(path, k.path) && !slices.ContainsFunc(sent, func(c *http.Cookie) bool { return c.Name == k.name }):
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b cookieKey) int {
		return cmp.Or(cmp.Compare(len(b.path), len(a.path)), cmp.Compare(a.name, b.name))
	})
	var header strings.Builder
	for _, k := range keys {
		if header.Len() > 0 {
			header.WriteString("; ")
		}
		c := s.stored[k]
		header.WriteString((&http.Cookie{Name: k.name, Value: c.value, Quoted: c.quoted}).String())
	}
	return header.String()
}

// expiry resolves Max-Age and Expires into one instant, Max-Age winning
// where both are given, as RFC 6265 5.3 says. net/http reports an absent
// Max-Age as 0 and any non-positive one as -1.
func expiry(c *http.Cookie, now time.Time) (expires time.Time, gone bool) {
	switch {
	case c.MaxAge < 0:
		return time.Time{}, true
	case c.MaxAge > 0:
		return now.Add(time.Duration(min(c.MaxAge, maxCookieAge)) * time.Second), false
	case c.Expires.IsZero():
		return time.Time{}, false
	}
	return c.Expires, !c.Expires.After(now)
}

// maxCookieAge is RFC 6265bis's 400-day cap, which also keeps a huge Max-Age
// from overflowing time.Duration into the past.
const maxCookieAge = 400 * 24 * 60 * 60

// requestPath is the escaped path RFC 6265 matches against, so %2F is not a
// separator.
func requestPath(u *url.URL) string {
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") {
		return "/"
	}
	return p
}

// defaultCookiePath is RFC 6265 5.1.4: a cookie with no usable Path covers
// the directory of the request that set it.
func defaultCookiePath(reqPath string) string {
	if i := strings.LastIndex(reqPath, "/"); i > 0 {
		return reqPath[:i]
	}
	return "/"
}

// pathMatches is RFC 6265 5.1.4: a cookie at /mcp covers /mcp and
// /mcp/messages, but not /mcp-admin.
func pathMatches(reqPath, cookiePath string) bool {
	switch {
	case reqPath == cookiePath:
		return true
	case !strings.HasPrefix(reqPath, cookiePath):
		return false
	}
	return strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/'
}
