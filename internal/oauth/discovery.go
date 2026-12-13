package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/config"
)

const (
	maxResponseBytes = 1 << 20
	requestTimeout   = 30 * time.Second
)

type discovery struct {
	resource string
	// prmScopes is nil when the protected resource metadata has no
	// scopes_supported, and empty when it lists none.
	prmScopes []string
	meta      *oauthex.AuthServerMeta
}

// discover finds the authorization server for serverURL the way mcp-remote
// does: protected resource metadata from the challenge's resource_metadata or
// the well-known paths, and without it, the server's origin.
func discover(ctx context.Context, hc *http.Client, serverURL, resourceMetadata string) (*discovery, error) {
	server, err := url.Parse(serverURL)
	if err != nil {
		return nil, err
	}
	d := &discovery{}
	issuer := origin(server)
	prm, err := fetchPRM(ctx, hc, server, resourceMetadata)
	if err != nil {
		return nil, err
	}
	if prm != nil {
		if err := checkPRM(server, prm); err != nil {
			return nil, err
		}
		d.resource, d.prmScopes, issuer = prm.Resource, prm.ScopesSupported, prm.AuthorizationServers[0]
	}
	if d.meta, err = fetchASMeta(ctx, hc, issuer); err != nil {
		return nil, err
	}
	return d, checkASMeta(d.meta, issuer)
}

func fetchPRM(ctx context.Context, hc *http.Client, server *url.URL, advertised string) (*oauthex.ProtectedResourceMetadata, error) {
	var candidates []string
	if advertised != "" {
		if err := requireHTTPS("resource_metadata", advertised); err != nil {
			return nil, err
		}
		candidates = []string{advertised}
	} else {
		if p := strings.TrimSuffix(server.EscapedPath(), "/"); p != "" {
			candidates = append(candidates, origin(server)+"/.well-known/oauth-protected-resource"+p)
		}
		candidates = append(candidates, origin(server)+"/.well-known/oauth-protected-resource")
	}
	for _, u := range candidates {
		var prm oauthex.ProtectedResourceMetadata
		found, err := getJSON(ctx, hc, u, &prm)
		if err != nil {
			return nil, fmt.Errorf("protected resource metadata: %w", err)
		}
		if found {
			return &prm, nil
		}
	}
	return nil, nil
}

// fetchASMeta tries the RFC 8414 and OpenID Connect locations for issuer.
// Unlike mcp-remote, it never guesses endpoints when none has metadata.
func fetchASMeta(ctx context.Context, hc *http.Client, issuer string) (*oauthex.AuthServerMeta, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	base := origin(u)
	candidates := []string{base + "/.well-known/oauth-authorization-server", base + "/.well-known/openid-configuration"}
	if p := strings.Trim(u.EscapedPath(), "/"); p != "" {
		candidates = []string{
			base + "/.well-known/oauth-authorization-server/" + p,
			base + "/.well-known/openid-configuration/" + p,
			base + "/" + p + "/.well-known/openid-configuration",
		}
	}
	for _, c := range candidates {
		var meta oauthex.AuthServerMeta
		found, err := getJSON(ctx, hc, c, &meta)
		if err != nil {
			return nil, fmt.Errorf("authorization server metadata: %w", err)
		}
		if found {
			return &meta, nil
		}
	}
	return nil, fmt.Errorf("no authorization server metadata for %s", issuer)
}

// getJSON fetches rawURL into v. It reports false for a 4xx status, which
// means the document does not exist there. hc refuses redirects.
func getJSON(ctx context.Context, hc *http.Client, rawURL string, v any) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return false, nil
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("GET %s: HTTP %s", rawURL, resp.Status)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return false, fmt.Errorf("GET %s: content type %q is not application/json", rawURL, mt)
	}
	if err := readJSON(resp.Body, v); err != nil {
		return false, fmt.Errorf("GET %s: %w", rawURL, err)
	}
	return true, nil
}

// readJSON decodes r into v. r must hold exactly one JSON value, optionally
// surrounded by whitespace, in at most maxResponseBytes.
func readJSON(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("the response is larger than %d bytes", maxResponseBytes)
	}
	return json.Unmarshal(data, v)
}

func checkPRM(server *url.URL, prm *oauthex.ProtectedResourceMetadata) error {
	res, err := url.Parse(prm.Resource)
	if err != nil || prm.Resource == "" || !resourceCovers(res, server) {
		return fmt.Errorf("protected resource metadata is for %q, which does not cover %s", prm.Resource, server)
	}
	if len(prm.AuthorizationServers) == 0 {
		return errors.New("protected resource metadata lists no authorization_servers")
	}
	return requireHTTPS("authorization_servers", prm.AuthorizationServers[0])
}

// resourceCovers is mcp-remote's resource check: the same origin, and a path
// equal to the server's path or a prefix of it that ends at a "/".
func resourceCovers(resource, server *url.URL) bool {
	if resource.Fragment != "" || resource.Scheme != server.Scheme ||
		!strings.EqualFold(resource.Hostname(), server.Hostname()) || port(resource) != port(server) {
		return false
	}
	return strings.HasPrefix(withSlash(server.Path), withSlash(resource.Path))
}

// checkASMeta requires the metadata's issuer to equal issuer exactly, as RFC
// 8414 section 3.3 says. mcp-remote ignores a trailing slash.
func checkASMeta(meta *oauthex.AuthServerMeta, issuer string) error {
	if meta.Issuer != issuer {
		return fmt.Errorf("%w: authorization server metadata names issuer %q, not %q", ErrSecurity, meta.Issuer, issuer)
	}
	for _, e := range []struct{ name, url string }{
		{"issuer", meta.Issuer},
		{"authorization_endpoint", meta.AuthorizationEndpoint},
		{"token_endpoint", meta.TokenEndpoint},
		{"registration_endpoint", meta.RegistrationEndpoint},
	} {
		if e.url == "" && e.name == "registration_endpoint" {
			continue
		}
		if err := requireHTTPS(e.name, e.url); err != nil {
			return err
		}
	}
	if len(meta.ResponseTypesSupported) > 0 && !slices.Contains(meta.ResponseTypesSupported, "code") {
		return errors.New("the authorization server does not support response type code")
	}
	if len(meta.CodeChallengeMethodsSupported) > 0 && !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return errors.New("the authorization server does not support PKCE with S256")
	}
	return nil
}

// requireHTTPS checks a URL from metadata or a challenge. Its error names
// the field but not the URL, whose query may hold anything.
func requireHTTPS(name, raw string) error {
	if _, err := config.ParseHTTPSURL(raw); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

func withSlash(p string) string {
	if strings.HasSuffix(p, "/") {
		return p
	}
	return p + "/"
}
