package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// tokenError is an OAuth error response from the token endpoint.
type tokenError struct {
	code, description string
}

func (e *tokenError) Error() string {
	if e.description == "" {
		return "token endpoint: " + e.code
	}
	return fmt.Sprintf("token endpoint: %s: %q", e.code, e.description)
}

// clientRejected reports an error that invalidates the client itself, so the
// next sign-in must register again.
func (e *tokenError) clientRejected() bool {
	return e.code == "invalid_client" || e.code == "unauthorized_client"
}

// requestToken posts form to the token endpoint with c's client
// authentication. Errors never include the response body.
func requestToken(ctx context.Context, hc *http.Client, endpoint string, c *clientInfo, form url.Values) (*token, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	switch c.AuthMethod {
	case "client_secret_post":
		form.Set("client_id", c.ID)
		form.Set("client_secret", c.Secret)
	case "client_secret_basic":
	default:
		form.Set("client_id", c.ID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.AuthMethod == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(c.ID), url.QueryEscape(c.Secret))
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var body struct {
		AccessToken      string      `json:"access_token"`
		TokenType        string      `json:"token_type"`
		ExpiresIn        json.Number `json:"expires_in"`
		RefreshToken     string      `json:"refresh_token"`
		Scope            string      `json:"scope"`
		Error            string      `json:"error"`
		ErrorDescription string      `json:"error_description"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&body)
	switch {
	case resp.StatusCode != http.StatusOK && body.Error != "":
		return nil, &tokenError{code: body.Error, description: truncate(body.ErrorDescription, 200)}
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("token endpoint: HTTP %s", resp.Status)
	case decodeErr != nil:
		return nil, errors.New("token endpoint: the response is not a valid token response")
	case body.AccessToken == "":
		return nil, errors.New("token endpoint: the response has no access_token")
	case body.TokenType != "" && !strings.EqualFold(body.TokenType, "bearer"):
		return nil, fmt.Errorf("token endpoint: unsupported token_type %q", body.TokenType)
	}
	tok := &token{Access: body.AccessToken, Refresh: body.RefreshToken, Scope: body.Scope}
	if n, err := body.ExpiresIn.Int64(); err == nil && n > 0 {
		tok.Expiry = time.Now().Add(time.Duration(n) * time.Second)
	}
	return tok, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
