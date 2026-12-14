package oauth

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// NewClient returns a client that sends requests through base's transport
// with the session's access token. On 401, or 403 with insufficient_scope, it
// recovers the session and replays the request. If the replay gets 403 with
// insufficient_scope after another rejection, it steps up and replays once
// more. Requests whose body cannot be replayed get the rejection as is.
func NewClient(base *http.Client, s *Session) *http.Client {
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &http.Client{
		Transport:     &transport{base: rt, s: s},
		CheckRedirect: base.CheckRedirect,
		Jar:           base.Jar,
		Timeout:       base.Timeout,
	}
}

type transport struct {
	base http.RoundTripper
	s    *Session
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	access, gen := t.s.bearer(ctx)
	resp, err := t.base.RoundTrip(withBearer(req, access))
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return resp, err
	}
	var prev *demand
	for err == nil {
		d, ok := t.s.demandFor(req, resp)
		if !ok || prev != nil && (prev.stepUp || !d.stepUp) {
			break
		}
		prev = &d
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err := t.s.advance(ctx, gen, d); err != nil {
			return nil, fmt.Errorf("HTTP %s: %w", resp.Status, err)
		}
		replay := req.Clone(ctx)
		if req.GetBody != nil {
			if replay.Body, err = req.GetBody(); err != nil {
				return nil, err
			}
		}
		access, gen = t.s.current()
		resp, err = t.base.RoundTrip(withBearer(replay, access))
		if err == nil && resp.StatusCode == http.StatusUnauthorized {
			t.s.latchIfSignInRejected(gen)
		}
	}
	return resp, err
}

func (t *transport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func withBearer(req *http.Request, access string) *http.Request {
	r := req.Clone(req.Context())
	if access != "" {
		r.Header.Set("Authorization", "Bearer "+access)
	}
	return r
}

type challenge struct {
	resourceMetadata string
	scope            []string
	err              string
}

func parseChallenge(h http.Header) challenge {
	cs, err := oauthex.ParseWWWAuthenticate(h.Values("WWW-Authenticate"))
	if err != nil {
		return challenge{}
	}
	for _, c := range cs {
		if c.Scheme == "bearer" {
			return challenge{
				resourceMetadata: c.Params["resource_metadata"],
				scope:            strings.Fields(c.Params["scope"]),
				err:              c.Params["error"],
			}
		}
	}
	return challenge{}
}
