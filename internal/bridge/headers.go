package bridge

import "net/http"

// WithHeaders returns a client that sends headers with every request, for the
// headers the user configured. Wrap only the client that talks to the MCP
// endpoint: a sign-in request reaches the authorization server, its metadata,
// or a registration endpoint through the unwrapped client, and those are not
// the configured server even when they share its host.
//
// Wrap the OAuth client rather than the other way round, so that the bearer
// token of a completed sign-in replaces a configured Authorization header.
func WithHeaders(c *http.Client, headers map[string]string) *http.Client {
	if len(headers) == 0 {
		return c
	}
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	out := *c
	out.Transport = &headerTransport{base: base, headers: headers}
	return &out
}

type headerTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	for name, value := range t.headers {
		// A configured Cookie joins the jar's cookies instead of replacing
		// them, so a legacy session stays pinned to the node that holds its
		// event stream. It goes first, because net/http reads the first
		// cookie of a name.
		if http.CanonicalHeaderKey(name) == "Cookie" {
			if held := r.Header.Get("Cookie"); held != "" {
				value += "; " + held
			}
		}
		// Not Set, which would canonicalize the name: a server that matches a
		// header name case-sensitively has to see the spelling the config used.
		r.Header.Del(name)
		r.Header[name] = []string{value}
	}
	return t.base.RoundTrip(r)
}

func (t *headerTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
