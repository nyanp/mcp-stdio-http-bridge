package bridge

import "net/http"

// WithHeaders returns a client that sends headers with every request, for the
// headers the user configured.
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
		if name == "Cookie" {
			if held := r.Header.Get("Cookie"); held != "" {
				value += "; " + held
			}
		}
		r.Header.Set(name, value)
	}
	return t.base.RoundTrip(r)
}

func (t *headerTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
