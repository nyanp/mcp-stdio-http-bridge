package oauth

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

const callbackPath = "/oauth/callback"

func (s *Session) signIn(ctx context.Context, d demand, granted []string) (opened bool, err error) {
	disc, err := discover(ctx, s.http, s.opts.ServerURL, d.challenge.resourceMetadata)
	if err != nil {
		return false, err
	}
	meta := disc.meta
	s.mu.Lock()
	rec := s.rec
	s.mu.Unlock()
	if rec.Issuer != meta.Issuer {
		if rec.Issuer != "" {
			s.log.Info("the authorization server changed; discarding the saved client and token")
		}
		rec, granted = record{}, nil
	}
	rec.Issuer, rec.TokenEndpoint, rec.Resource = meta.Issuer, meta.TokenEndpoint, disc.resource

	cb, err := listen(s.opts.ServerURL)
	if err != nil {
		return false, err
	}
	defer cb.close()

	scopeFor := func(registered string) []string {
		return withOfflineAccess(union(granted, baseScope(d.challenge.scope, disc.prmScopes, registered, meta.ScopesSupported)), meta)
	}
	c := rec.Client
	if !s.reusable(c, meta, cb.redirectURI) {
		if c, err = s.newClient(ctx, meta, cb.redirectURI, strings.Join(scopeFor(""), " ")); err != nil {
			return false, err
		}
		rec.Client, rec.Token = c, nil
	}
	s.update(func(r *record) { *r = rec })
	scope := scopeFor(c.Scope)

	verifier, state := oauth2.GenerateVerifier(), rand.Text()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.ID},
		"redirect_uri":          {cb.redirectURI},
		"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}
	if len(scope) > 0 {
		q.Set("scope", strings.Join(scope, " "))
	}
	if slices.Contains(scope, "offline_access") {
		q.Set("prompt", "consent")
	}
	if rec.Resource != "" {
		q.Set("resource", rec.Resource)
	}
	authURL, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return false, err
	}
	for k, v := range authURL.Query() {
		if !q.Has(k) {
			q[k] = v
		}
	}
	authURL.RawQuery = q.Encode()

	cb.serve(state, meta.Issuer, meta.AuthorizationResponseIssParameterSupported)
	// The URL carries the state and the PKCE challenge, never a secret, and
	// it is the only way to sign in when the browser does not open or opens
	// in the wrong profile or on the wrong machine.
	s.log.Info("opening the browser to sign in", "url", authURL.String(), "redirect_uri", cb.redirectURI)
	s.notify("to sign in, open this URL in your browser: " + authURL.String())
	if err := s.opts.OpenBrowser(authURL.String()); err != nil {
		s.log.Warn("could not open the browser; open the sign-in URL above manually", "err", err)
		s.notify(fmt.Sprintf("could not open the browser (%v); open the URL above manually", err))
	}
	code, err := cb.wait(ctx, s.opts.AuthTimeout)
	if err != nil {
		return true, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cb.redirectURI}, "code_verifier": {verifier}}
	if rec.Resource != "" {
		form.Set("resource", rec.Resource)
	}
	tok, err := requestToken(ctx, s.http, meta.TokenEndpoint, c, form)
	if err != nil {
		var te *tokenError
		if errors.As(err, &te) && te.clientRejected() {
			s.update(func(r *record) { r.Client, r.Token = nil, nil })
		}
		return true, err
	}
	if tok.Scope == "" {
		tok.Scope = strings.Join(scope, " ")
	}
	s.setToken(tok, true)
	s.log.Info("signed in")
	return true, nil
}

func (s *Session) reusable(c *clientInfo, meta *oauthex.AuthServerMeta, redirectURI string) bool {
	if c == nil {
		return false
	}
	if s.useCIMD(meta) {
		return c.Kind == clientCIMD && c.ID == s.opts.ClientMetadataURL
	}
	return c.Kind == clientDCR && slices.Contains(c.RedirectURIs, redirectURI)
}

func (s *Session) useCIMD(meta *oauthex.AuthServerMeta) bool {
	return s.opts.ClientMetadataURL != "" && meta.ClientIDMetadataDocumentSupported
}

func (s *Session) newClient(ctx context.Context, meta *oauthex.AuthServerMeta, redirectURI, scope string) (*clientInfo, error) {
	if s.useCIMD(meta) {
		return &clientInfo{Kind: clientCIMD, ID: s.opts.ClientMetadataURL, AuthMethod: "none", RedirectURIs: []string{redirectURI}}, nil
	}
	if s.opts.ClientMetadataURL != "" {
		s.log.Info("the authorization server does not support client ID metadata documents; registering a client")
	}
	if meta.RegistrationEndpoint == "" {
		return nil, errors.New("the authorization server has no registration_endpoint, and no client ID metadata document can be used")
	}
	method := "none"
	for _, m := range []string{"none", "client_secret_post", "client_secret_basic"} {
		if slices.Contains(meta.TokenEndpointAuthMethodsSupported, m) {
			method = m
			break
		}
	}
	resp, err := oauthex.RegisterClient(ctx, meta.RegistrationEndpoint, &oauthex.ClientRegistrationMetadata{
		RedirectURIs:            []string{redirectURI},
		TokenEndpointAuthMethod: method,
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		ClientName:              "MCP Bridge",
		SoftwareID:              "mcp-bridge",
		SoftwareVersion:         s.opts.Version,
		Scope:                   scope,
		ApplicationType:         "native",
	}, s.http)
	if err != nil {
		return nil, registrationError(err)
	}
	c := &clientInfo{
		Kind:         clientDCR,
		ID:           resp.ClientID,
		Secret:       resp.ClientSecret,
		AuthMethod:   method,
		RedirectURIs: resp.RedirectURIs,
		Scope:        resp.Scope,
	}
	if resp.TokenEndpointAuthMethod != "" {
		c.AuthMethod = resp.TokenEndpointAuthMethod
	}
	if len(c.RedirectURIs) == 0 {
		c.RedirectURIs = []string{redirectURI}
	}
	switch c.AuthMethod {
	case "none":
	case "client_secret_post", "client_secret_basic":
		if c.Secret == "" {
			return nil, fmt.Errorf("client registration returned no client secret for %s", c.AuthMethod)
		}
	default:
		return nil, fmt.Errorf("client registration chose an unsupported token_endpoint_auth_method %q", c.AuthMethod)
	}
	s.log.Info("registered a client", "token_endpoint_auth_method", c.AuthMethod)
	return c, nil
}

// registrationError keeps the SDK's registration errors out of the log when
// they may quote the response body, which can hold a client secret.
func registrationError(err error) error {
	var re *oauthex.ClientRegistrationError
	if errors.As(err, &re) {
		return fmt.Errorf("client registration failed: %s", re.ErrorCode)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("client registration failed: %w", withoutQuery(ue))
	}
	return errors.New("client registration failed; the response is not logged")
}

// baseScope picks the scope in mcp-remote's order: the challenge, the
// protected resource metadata (an empty list means no scope), the client
// registration, the authorization server metadata, then a fixed fallback.
func baseScope(challenged, prm []string, registered string, supported []string) []string {
	switch {
	case len(challenged) > 0:
		return challenged
	case prm != nil:
		return prm
	case registered != "":
		return strings.Fields(registered)
	case len(supported) > 0:
		return supported
	}
	return []string{"openid", "email", "profile"}
}

func withOfflineAccess(scope []string, meta *oauthex.AuthServerMeta) []string {
	if slices.Contains(meta.ScopesSupported, "offline_access") {
		return union(scope, []string{"offline_access"})
	}
	return scope
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// callbackPort is mcp-remote's port for serverURL. A stable port keeps one
// client registration valid across runs.
func callbackPort(serverURL string) int {
	sum := md5.Sum([]byte(serverURL))
	return 3335 + int(binary.BigEndian.Uint16(sum[:2]))%45816
}

type callback struct {
	ln          net.Listener
	srv         *http.Server
	served      chan struct{}
	redirectURI string
	result      chan callbackResult
}

type callbackResult struct {
	code string
	err  error
}

func listen(serverURL string) (*callback, error) {
	first := callbackPort(serverURL)
	var err error
	for p := first; p < first+8; p++ {
		var ln net.Listener
		if ln, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p))); err == nil {
			return &callback{
				ln:          ln,
				redirectURI: "http://127.0.0.1:" + strconv.Itoa(p) + callbackPath,
				result:      make(chan callbackResult, 1),
			}, nil
		}
	}
	return nil, fmt.Errorf("no free port for the sign-in callback in %d-%d: %w", first, first+7, err)
}

const (
	signedInPage = "<!doctype html><title>Signed in</title><p>Signed in. You can close this tab.</p>"
	failedPage   = "<!doctype html><title>Sign-in failed</title><p>Sign-in failed. You can close this tab. The mcp-bridge log has the details.</p>"
)

func (cb *callback) serve(state, issuer string, issRequired bool) {
	cb.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != callbackPath {
				http.NotFound(w, r)
				return
			}
			code, err := checkCallback(r.URL.Query(), state, issuer, issRequired)
			// Hand over the result before the browser sees the page, so a
			// shutdown that the page leads to cannot hide it.
			select {
			case cb.result <- callbackResult{code, err}:
			default:
			}
			h := w.Header()
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Content-Security-Policy", "default-src 'none'")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, failedPage)
			} else {
				io.WriteString(w, signedInPage)
			}
			w.(http.Flusher).Flush()
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	cb.served = make(chan struct{})
	go func() {
		defer close(cb.served)
		cb.srv.Serve(cb.ln)
	}()
}

func (cb *callback) wait(ctx context.Context, timeout time.Duration) (string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-cb.result:
		return r.code, r.err
	case <-timer.C:
		return "", fmt.Errorf("no sign-in within %v", timeout)
	case <-ctx.Done():
		select {
		case r := <-cb.result:
			return r.code, r.err
		default:
			return "", ctx.Err()
		}
	}
}

func (cb *callback) close() {
	if cb.srv == nil {
		cb.ln.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if cb.srv.Shutdown(ctx) != nil {
		cb.srv.Close()
	}
	<-cb.served
}

var errorCode = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// checkCallback validates the authorization response: state, then the RFC
// 9207 issuer, which the server must send when it advertises support and
// must match whenever it is present.
func checkCallback(q url.Values, state, issuer string, issRequired bool) (string, error) {
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		return "", fmt.Errorf("%w: the sign-in callback has the wrong state", ErrSecurity)
	}
	if iss, ok := q["iss"]; ok || issRequired {
		if !ok || iss[0] != issuer {
			return "", fmt.Errorf("%w: the sign-in callback names a different issuer", ErrSecurity)
		}
	}
	if e := q.Get("error"); e != "" {
		if !errorCode.MatchString(e) {
			e = "an invalid error code"
		}
		return "", fmt.Errorf("the authorization server returned %s", e)
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("the sign-in callback has no authorization code")
	}
	return code, nil
}
