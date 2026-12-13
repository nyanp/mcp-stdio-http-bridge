// Package oauth signs the bridge in to an MCP server with OAuth 2.1: the
// authorization code flow with PKCE in the user's browser, dynamic client
// registration or a client ID metadata document, and refresh tokens.
package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nyanp/mcp-stdio-http-bridge/internal/tokenstore"
)

// ErrSecurity marks a sign-in that failed a security check: a callback with
// the wrong state or issuer, or authorization server metadata for another
// issuer. The bridge stops instead of retrying.
var ErrSecurity = errors.New("security check failed")

// refreshMargin is how long before expiry a token is refreshed.
const refreshMargin = 60 * time.Second

// record is what the bridge saves for one server URL. It belongs to one
// authorization server, so a different issuer discards the client and token.
type record struct {
	Issuer        string `json:"issuer,omitempty"`
	TokenEndpoint string `json:"token_endpoint,omitempty"`
	// Resource is the RFC 8707 resource indicator. It is empty when the
	// server has no protected resource metadata.
	Resource string      `json:"resource,omitempty"`
	Client   *clientInfo `json:"client,omitempty"`
	Token    *token      `json:"token,omitempty"`
}

type clientKind string

const (
	clientDCR  clientKind = "dcr"
	clientCIMD clientKind = "cimd"
)

type clientInfo struct {
	Kind clientKind `json:"kind"`
	ID   string     `json:"id"`
	// Secret is set only when the authorization server issued one.
	Secret       string   `json:"secret,omitempty"`
	AuthMethod   string   `json:"token_endpoint_auth_method"`
	RedirectURIs []string `json:"redirect_uris"`
	// Scope is the scope the registration response granted.
	Scope string `json:"scope,omitempty"`
}

type token struct {
	Access  string    `json:"access"`
	Refresh string    `json:"refresh,omitempty"`
	Expiry  time.Time `json:"expiry,omitzero"`
	Scope   string    `json:"scope,omitempty"`
}

// Store persists the record for a server URL.
type Store interface {
	Load(key string) ([]byte, error)
	Save(key string, data []byte) error
}

type Options struct {
	ServerURL string
	// ClientMetadataURL is the client ID when the authorization server
	// supports client ID metadata documents. Without it, or without that
	// support, the session registers a client dynamically.
	ClientMetadataURL string
	Store             Store
	OpenBrowser       func(url string) error
	AuthTimeout       time.Duration
	// OnFatal is called with an error wrapping ErrSecurity.
	OnFatal func(error)
	// Version is the software_version sent in client registration.
	Version string
	Log     *slog.Logger
}

// Session holds the sign-in for one server URL. When the server rejects a
// request, the session refreshes the token once, then signs in through the
// browser. One recovery runs at a time, and concurrent requests wait for it.
type Session struct {
	opts Options
	http *http.Client
	log  *slog.Logger

	mu  sync.Mutex
	rec record
	// gen counts the tokens the session has obtained. A request rejected
	// with generation g needs a recovery only while gen is still g.
	gen          uint64
	refreshTried bool
	signInGen    uint64
	flight       *flight
	// failed latches a failed browser sign-in, so no other browser opens
	// until the bridge restarts.
	failed error
}

type flight struct {
	done        chan struct{}
	interactive bool
	err         error
	canceled    bool
}

// demand is what a rejected request needs from the session.
type demand struct {
	interactive bool
	stepUp      bool
	challenge   challenge
}

// NewSession loads the saved record for opts.ServerURL. OAuth requests use
// httpClient, the same client as MCP traffic.
func NewSession(httpClient *http.Client, opts Options) *Session {
	s := &Session{opts: opts, http: httpClient, log: opts.Log}
	data, err := opts.Store.Load(opts.ServerURL)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case errors.Is(err, tokenstore.ErrUnreadable):
		s.log.Info("ignoring a saved sign-in that cannot be decrypted, such as one copied from another user or machine", "err", err)
	case err != nil:
		s.log.Warn("cannot read the saved sign-in; signing in again when the server asks", "err", err)
	case json.Unmarshal(data, &s.rec) != nil:
		s.rec = record{}
		s.log.Info("ignoring a saved sign-in that is corrupt")
	case s.rec.Token != nil:
		s.log.Info("using the saved sign-in", "issuer", s.rec.Issuer)
	}
	return s
}

// bearer returns the access token to send and its generation. It refreshes
// first when the token expires within refreshMargin.
func (s *Session) bearer(ctx context.Context) (string, uint64) {
	s.mu.Lock()
	tok, gen := s.rec.Token, s.gen
	due := tok != nil && tok.Refresh != "" && !tok.Expiry.IsZero() && time.Until(tok.Expiry) < refreshMargin && !s.refreshTried
	s.mu.Unlock()
	if due {
		s.recover(ctx, gen, demand{})
	}
	return s.current()
}

func (s *Session) current() (string, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rec.Token == nil {
		return "", s.gen
	}
	return s.rec.Token.Access, s.gen
}

// demandFor returns what resp asks of the session, if anything. DELETE ends
// the MCP session on shutdown, so it never triggers a recovery.
func (s *Session) demandFor(req *http.Request, resp *http.Response) (demand, bool) {
	if req.Method == http.MethodDelete {
		return demand{}, false
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return demand{interactive: true, challenge: parseChallenge(resp.Header)}, true
	case http.StatusForbidden:
		ch := parseChallenge(resp.Header)
		if ch.err != "insufficient_scope" || s.granted(ch.scope) {
			return demand{}, false
		}
		return demand{interactive: true, stepUp: true, challenge: ch}, true
	}
	return demand{}, false
}

// granted reports whether the current token already has every scope, in
// which case a step-up cannot help.
func (s *Session) granted(scope []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rec.Token == nil {
		return false
	}
	have := strings.Fields(s.rec.Token.Scope)
	for _, sc := range scope {
		if !slices.Contains(have, sc) {
			return false
		}
	}
	return true
}

// recover brings the session past token generation gen. It joins the
// recovery in flight, or runs one in the caller's goroutine with ctx.
func (s *Session) recover(ctx context.Context, gen uint64, d demand) error {
	for {
		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			return nil
		}
		if f := s.flight; f != nil {
			s.mu.Unlock()
			select {
			case <-f.done:
			case <-ctx.Done():
				return ctx.Err()
			}
			if f.err != nil && !f.canceled && (f.interactive || !d.interactive) {
				return f.err
			}
			continue
		}
		f := &flight{done: make(chan struct{}), interactive: d.interactive}
		s.flight = f
		s.mu.Unlock()

		f.err = s.run(ctx, d)
		f.canceled = ctx.Err() != nil
		s.mu.Lock()
		s.flight = nil
		s.mu.Unlock()
		close(f.done)
		return f.err
	}
}

func (s *Session) run(ctx context.Context, d demand) error {
	s.mu.Lock()
	rec, failed := s.rec, s.failed
	refresh := !d.stepUp && !s.refreshTried && rec.Token != nil && rec.Token.Refresh != "" && rec.Client != nil
	if refresh {
		s.refreshTried = true
	}
	s.mu.Unlock()

	if refresh {
		err := s.refresh(ctx, rec)
		if err == nil || ctx.Err() != nil {
			return err
		}
		s.log.Warn("could not refresh the access token", "err", err)
	}
	if !d.interactive {
		return nil
	}
	if failed != nil {
		return failed
	}
	var granted []string
	if rec.Token != nil {
		granted = strings.Fields(rec.Token.Scope)
	}
	opened, err := s.signIn(ctx, d, granted)
	switch {
	case err == nil || ctx.Err() != nil:
	case errors.Is(err, ErrSecurity):
		s.latch(err)
		s.log.Error("sign-in failed a security check; stopping", "err", err)
		s.opts.OnFatal(err)
	case opened:
		err = s.latch(fmt.Errorf("browser sign-in failed: %w; restart the MCP server in Claude Desktop to try again", err))
		s.log.Error("browser sign-in failed; no new browser opens until the bridge restarts", "err", err)
	default:
		s.log.Warn("sign-in failed before the browser opened", "err", err)
	}
	return err
}

// rejected latches a failure when the server rejects the token a browser
// sign-in just produced, so that each later request does not open a browser.
func (s *Session) rejected(gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != 0 && gen == s.signInGen && s.failed == nil {
		s.failed = errors.New("the server rejected the access token from a new sign-in; restart the MCP server in Claude Desktop to try again")
		s.log.Error("the server rejected the access token from a new sign-in; no new browser opens until the bridge restarts")
	}
}

func (s *Session) latch(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.failed = err
	}
	return s.failed
}

func (s *Session) refresh(ctx context.Context, rec record) error {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rec.Token.Refresh}}
	if rec.Resource != "" {
		form.Set("resource", rec.Resource)
	}
	tok, err := requestToken(ctx, s.http, rec.TokenEndpoint, rec.Client, form)
	if err != nil {
		var te *tokenError
		if errors.As(err, &te) {
			s.update(func(r *record) {
				r.Token = nil
				if te.clientRejected() {
					r.Client = nil
				}
			})
		}
		return err
	}
	if tok.Refresh == "" {
		tok.Refresh = rec.Token.Refresh
	}
	if tok.Scope == "" {
		tok.Scope = rec.Token.Scope
	}
	s.setToken(tok, false)
	s.log.Info("refreshed the access token")
	return nil
}

func (s *Session) setToken(tok *token, signedIn bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec.Token = tok
	s.gen++
	s.refreshTried = false
	if signedIn {
		s.signInGen = s.gen
	}
	s.saveLocked()
}

func (s *Session) update(f func(*record)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.rec)
	s.saveLocked()
}

func (s *Session) saveLocked() {
	data, err := json.Marshal(s.rec)
	if err == nil {
		err = s.opts.Store.Save(s.opts.ServerURL, data)
	}
	if err != nil {
		s.log.Warn("could not save the sign-in; the next start signs in again", "err", err)
	}
}
