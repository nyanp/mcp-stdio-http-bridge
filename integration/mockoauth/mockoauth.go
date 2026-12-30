// Package mockoauth is a scripted OAuth 2.1 authorization server for tests.
// Protect puts its bearer tokens in front of a mockmcp server and serves the
// protected resource metadata. Knobs script each failure the bridge handles,
// and counters let tests synchronize without sleeping.
package mockoauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

// Scope is the scope the protected resource challenges for.
const Scope = "mcp:tools"

// Mode is how /authorize answers, standing in for the user and the browser.
type Mode int

const (
	// Approve redirects back with a code, the state, and iss.
	Approve Mode = iota
	// Deny redirects back with error=access_denied.
	Deny
	WrongState
	WrongIssuer
	MissingIssuer
	// Abandon shows the login page and never redirects.
	Abandon
)

type Stats struct {
	Registrations  int
	Authorizations int
	CodeExchanges  int
	Refreshes      int
	Unauthorized   int
}

// Server is a running mock authorization server. Create it with New.
type Server struct {
	*mockmcp.TLSServer
	Issuer   string
	Resource string

	// Unauthorized gets the method of each request Protect answers with 401.
	Unauthorized chan string
	Requests     chan http.Header

	mu               sync.Mutex
	meta             map[string]any
	mode             Mode
	requiredScope    string
	lifetime         time.Duration
	redirectMetadata bool
	omitMetadataURL  bool
	clients          map[string]*client
	codes            map[string]*grant
	access           map[string]*grant
	refresh          map[string]*grant
	secrets          []string
	stats            Stats
	problems         []string
}

type client struct {
	secret, method string
	redirectURIs   []string
}

type grant struct {
	clientID, redirectURI, challenge, scope string
	expired                                 bool
}

// New starts an authorization server whose issuer has the path /oauth, for
// the protected resource at resource. The test fails at cleanup if the
// bridge broke the protocol.
func New(t testing.TB, resource string) *Server {
	return NewWithTLS(t, resource, mockmcp.TLSOptions{})
}

// NewWithTLS is New with a chosen server certificate. A test that moves the
// server to a host the certificate names assigns Origin and Issuer and then
// calls ResetMetadata.
func NewWithTLS(t testing.TB, resource string, tlsOpts mockmcp.TLSOptions) *Server {
	s := &Server{
		Resource:     resource,
		Unauthorized: make(chan string, 64),
		Requests:     make(chan http.Header, 64),
		lifetime:     time.Hour,
		clients:      map[string]*client{},
		codes:        map[string]*grant{},
		access:       map[string]*grant{},
		refresh:      map[string]*grant{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/oauth", s.serveMetadata)
	mux.HandleFunc("POST /oauth/register", s.serveRegister)
	mux.HandleFunc("GET /oauth/authorize", s.serveAuthorize)
	mux.HandleFunc("POST /oauth/token", s.serveToken)
	s.TLSServer = mockmcp.StartTLS(t, s.refuseCookies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.record(r)
		mux.ServeHTTP(w, r)
	})), tlsOpts)
	s.Issuer = s.Origin + "/oauth"
	s.ResetMetadata()
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, p := range s.problems {
			t.Errorf("mockoauth: %s", p)
		}
	})
	return s
}

// ResetMetadata restores the default authorization server metadata.
func (s *Server) ResetMetadata() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meta = map[string]any{
		"issuer":                                         s.Issuer,
		"authorization_endpoint":                         s.Issuer + "/authorize",
		"token_endpoint":                                 s.Issuer + "/token",
		"registration_endpoint":                          s.Issuer + "/register",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"scopes_supported":                               []string{Scope, "mcp:admin", "offline_access"},
		"authorization_response_iss_parameter_supported": true,
	}
}

// EditMetadata changes the authorization server metadata. Metadata left
// empty is not found.
func (s *Server) EditMetadata(edit func(map[string]any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edit(s.meta)
}

// RedirectMetadata makes the metadata endpoint answer with a redirect.
func (s *Server) RedirectMetadata(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redirectMetadata = on
}

// OmitResourceMetadataURL leaves resource_metadata out of challenges, so the
// client must find the metadata at the well-known path.
func (s *Server) OmitResourceMetadataURL() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.omitMetadataURL = true
}

func (s *Server) SetMode(m Mode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = m
}

// RequireScope makes Protect answer 403 insufficient_scope to tokens
// without scope.
func (s *Server) RequireScope(scope string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requiredScope = scope
}

// SetTokenLifetime sets the expires_in of new access tokens. Tokens stay
// valid on the server until ExpireAccessTokens.
func (s *Server) SetTokenLifetime(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lifetime = d
}

// ExpireAccessTokens makes every access token issued so far invalid.
func (s *Server) ExpireAccessTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.access {
		g.expired = true
	}
}

// RevokeAll invalidates every access and refresh token.
func (s *Server) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.access)
	clear(s.refresh)
}

// InvalidateClients forgets every registered client and its tokens, as an
// authorization server does after deleting registrations.
func (s *Server) InvalidateClients() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.clients)
	clear(s.access)
	clear(s.refresh)
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Secrets returns every token, code, client secret, PKCE verifier, and state
// the server has issued or received.
func (s *Server) Secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.secrets)
}

func (s *Server) refuseCookies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			s.mu.Lock()
			s.problem("%s %s carried a Cookie header", r.Method, r.URL.Path)
			s.mu.Unlock()
		}
		next.ServeHTTP(w, r)
	})
}

// Protect serves the protected resource metadata and lets through only
// requests with a valid access token.
func (s *Server) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource") {
			s.record(r)
			writeJSON(w, http.StatusOK, map[string]any{
				"resource":              s.Resource,
				"authorization_servers": []string{s.Issuer},
				"scopes_supported":      []string{Scope},
			})
			return
		}
		status, challenge := s.check(r)
		if status == 0 {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(status)
		if status == http.StatusUnauthorized {
			select {
			case s.Unauthorized <- r.Method:
			default:
			}
		}
	})
}

func (s *Server) record(r *http.Request) {
	select {
	case s.Requests <- r.Header.Clone():
	default:
	}
}

func (s *Server) check(r *http.Request) (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	metadata := ""
	if !s.omitMetadataURL {
		metadata = fmt.Sprintf(`, resource_metadata="%s/.well-known/oauth-protected-resource/mcp"`, strings.TrimSuffix(s.Resource, "/mcp"))
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	g := s.access[tok]
	switch {
	case !ok:
		s.stats.Unauthorized++
		return http.StatusUnauthorized, fmt.Sprintf(`Bearer scope="%s"%s`, Scope, metadata)
	case g == nil || g.expired:
		s.stats.Unauthorized++
		return http.StatusUnauthorized, fmt.Sprintf(`Bearer error="invalid_token"%s`, metadata)
	case s.requiredScope != "" && !slices.Contains(strings.Fields(g.scope), s.requiredScope):
		return http.StatusForbidden, fmt.Sprintf(`Bearer error="insufficient_scope", scope="%s"%s`, s.requiredScope, metadata)
	}
	return 0, ""
}

func (s *Server) serveMetadata(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	meta, redirect := maps.Clone(s.meta), s.redirectMetadata
	s.mu.Unlock()
	if redirect {
		http.Redirect(w, r, s.Origin+"/.well-known/elsewhere", http.StatusFound)
		return
	}
	if len(meta) == 0 {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) serveRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RedirectURIs    []string `json:"redirect_uris"`
		AuthMethod      string   `json:"token_endpoint_auth_method"`
		GrantTypes      []string `json:"grant_types"`
		ApplicationType string   `json:"application_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Registrations++
	for _, u := range req.RedirectURIs {
		if !isLoopbackCallback(u) {
			s.problem("registered redirect URI %q is not a 127.0.0.1 callback", u)
		}
	}
	if req.ApplicationType != "native" || !slices.Contains(req.GrantTypes, "refresh_token") {
		s.problem("registration %+v lacks application_type native or the refresh_token grant", req)
	}
	c := &client{method: req.AuthMethod, redirectURIs: req.RedirectURIs}
	id := rand.Text()
	resp := map[string]any{"client_id": id, "redirect_uris": req.RedirectURIs, "token_endpoint_auth_method": req.AuthMethod}
	if req.AuthMethod != "none" {
		c.secret = s.secret()
		resp["client_secret"] = c.secret
	}
	s.clients[id] = c
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Authorizations++
	state, redirectURI := q.Get("state"), q.Get("redirect_uri")
	s.secrets = append(s.secrets, state)
	if !s.redirectAllowed(q.Get("client_id"), redirectURI) {
		s.problem("authorize: redirect_uri %q is not registered for client %q", redirectURI, q.Get("client_id"))
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	back := url.Values{"state": {state}, "iss": {s.Issuer}}
	switch {
	case q.Get("response_type") != "code", q.Get("code_challenge_method") != "S256", q.Get("code_challenge") == "",
		state == "", q.Get("resource") != s.Resource:
		s.problem("authorize: bad request %v", q)
		back.Set("error", "invalid_request")
	case s.mode == Abandon:
		fmt.Fprint(w, "<p>Sign in</p>")
		return
	case s.mode == Deny:
		back.Set("error", "access_denied")
	default:
		code := s.secret()
		s.codes[code] = &grant{clientID: q.Get("client_id"), redirectURI: redirectURI, challenge: q.Get("code_challenge"), scope: q.Get("scope")}
		back.Set("code", code)
		switch s.mode {
		case WrongState:
			back.Set("state", "not-the-state")
		case WrongIssuer:
			back.Set("iss", "https://evil.example.com")
		case MissingIssuer:
			back.Del("iss")
		}
	}
	http.Redirect(w, r, redirectURI+"?"+back.Encode(), http.StatusFound)
}

func (s *Server) redirectAllowed(clientID, redirectURI string) bool {
	if c := s.clients[clientID]; c != nil {
		return slices.Contains(c.redirectURIs, redirectURI)
	}
	return s.cimd(clientID) && isLoopbackCallback(redirectURI)
}

func (s *Server) cimd(clientID string) bool {
	supported, _ := s.meta["client_id_metadata_document_supported"].(bool)
	return supported && strings.HasPrefix(clientID, "https://")
}

func (s *Server) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	f := r.PostForm
	s.mu.Lock()
	defer s.mu.Unlock()
	clientID, ok := s.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
		return
	}
	if f.Get("resource") != s.Resource {
		s.problem("token: resource %q, want %q", f.Get("resource"), s.Resource)
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		s.stats.CodeExchanges++
		verifier := f.Get("code_verifier")
		s.secrets = append(s.secrets, verifier)
		g := s.codes[f.Get("code")]
		delete(s.codes, f.Get("code"))
		sum := sha256.Sum256([]byte(verifier))
		switch {
		case g == nil || g.clientID != clientID || g.redirectURI != f.Get("redirect_uri"):
			s.problem("token: code, client, or redirect_uri does not match")
		case base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge:
			s.problem("token: code_verifier does not match the S256 challenge")
		default:
			s.issue(w, clientID, g.scope)
			return
		}
	case "refresh_token":
		s.stats.Refreshes++
		g := s.refresh[f.Get("refresh_token")]
		delete(s.refresh, f.Get("refresh_token"))
		if g != nil && g.clientID == clientID {
			s.issue(w, clientID, g.scope)
			return
		}
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "the grant is invalid"})
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	if id, secret, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		c := s.clients[id]
		return id, c != nil && c.method == "client_secret_basic" && c.secret == secret
	}
	id := r.PostForm.Get("client_id")
	if c := s.clients[id]; c != nil {
		switch c.method {
		case "none":
			return id, true
		case "client_secret_post":
			return id, c.secret == r.PostForm.Get("client_secret")
		}
		return id, false
	}
	return id, s.cimd(id)
}

func (s *Server) issue(w http.ResponseWriter, clientID, scope string) {
	access, refresh := s.secret(), s.secret()
	s.access[access] = &grant{clientID: clientID, scope: scope}
	s.refresh[refresh] = &grant{clientID: clientID, scope: scope}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(s.lifetime / time.Second),
		"refresh_token": refresh,
		"scope":         scope,
	})
}

func (s *Server) secret() string {
	v := rand.Text()
	s.secrets = append(s.secrets, v)
	return v
}

func (s *Server) problem(format string, args ...any) {
	s.problems = append(s.problems, fmt.Sprintf(format, args...))
}

func isLoopbackCallback(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.Path == "/oauth/callback"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
