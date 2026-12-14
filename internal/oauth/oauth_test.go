package oauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func TestCallbackPortMatchesMCPRemote(t *testing.T) {
	// Computed with Node: 3335 + parseInt(md5(url).slice(0, 4), 16) % 45816.
	for url, want := range map[string]int{
		"https://example.com/mcp":               37931,
		"https://customer.example.com:8443/a/b": 20928,
	} {
		if got := callbackPort(url); got != want {
			t.Errorf("callbackPort(%q) = %d, want %d", url, got, want)
		}
	}
}

func TestResourceCovers(t *testing.T) {
	server, _ := url.Parse("https://example.com/api/mcp")
	for resource, want := range map[string]bool{
		"https://example.com/api/mcp":      true,
		"https://example.com/api/mcp/":     true,
		"https://example.com/api":          true,
		"https://example.com/":             true,
		"https://example.com":              true,
		"https://EXAMPLE.com:443/api":      true,
		"https://example.com/ap":           false,
		"https://example.com/api/mcp/more": false,
		"https://example.com/other":        false,
		"http://example.com/api/mcp":       false,
		"https://example.com:8443/api/mcp": false,
		"https://evil.example.com/api/mcp": false,
		"https://example.com/api/mcp#x":    false,
	} {
		u, err := url.Parse(resource)
		if err != nil {
			t.Fatal(err)
		}
		if got := resourceCovers(u, server); got != want {
			t.Errorf("resourceCovers(%q) = %v, want %v", resource, got, want)
		}
	}
}

func TestCheckASMeta(t *testing.T) {
	const issuer = "https://auth.example.com/tenant"
	valid := func() *oauthex.AuthServerMeta {
		return &oauthex.AuthServerMeta{
			Issuer:                        issuer,
			AuthorizationEndpoint:         issuer + "/authorize",
			TokenEndpoint:                 issuer + "/token",
			RegistrationEndpoint:          issuer + "/register",
			ResponseTypesSupported:        []string{"code"},
			CodeChallengeMethodsSupported: []string{"S256"},
		}
	}
	if err := checkASMeta(valid(), issuer); err != nil {
		t.Fatalf("valid metadata: %v", err)
	}
	cases := map[string]struct {
		edit     func(*oauthex.AuthServerMeta)
		security bool
		ok       bool
	}{
		"other issuer":              {func(m *oauthex.AuthServerMeta) { m.Issuer = "https://evil.example.com/tenant" }, true, false},
		"issuer with another path":  {func(m *oauthex.AuthServerMeta) { m.Issuer = "https://auth.example.com" }, true, false},
		"issuer with a slash added": {func(m *oauthex.AuthServerMeta) { m.Issuer = issuer + "/" }, true, false},
		"http authorization":        {func(m *oauthex.AuthServerMeta) { m.AuthorizationEndpoint = "http://auth.example.com/a" }, false, false},
		"http token":                {func(m *oauthex.AuthServerMeta) { m.TokenEndpoint = "http://auth.example.com/t" }, false, false},
		"http registration":         {func(m *oauthex.AuthServerMeta) { m.RegistrationEndpoint = "http://auth.example.com/r" }, false, false},
		"javascript token":          {func(m *oauthex.AuthServerMeta) { m.TokenEndpoint = "javascript:alert(1)" }, false, false},
		"missing token endpoint":    {func(m *oauthex.AuthServerMeta) { m.TokenEndpoint = "" }, false, false},
		"userinfo in endpoint":      {func(m *oauthex.AuthServerMeta) { m.AuthorizationEndpoint = "https://u:p@auth.example.com/a" }, false, false},
		"no code response type":     {func(m *oauthex.AuthServerMeta) { m.ResponseTypesSupported = []string{"token"} }, false, false},
		"only plain PKCE":           {func(m *oauthex.AuthServerMeta) { m.CodeChallengeMethodsSupported = []string{"plain"} }, false, false},
		"no PKCE methods listed":    {func(m *oauthex.AuthServerMeta) { m.CodeChallengeMethodsSupported = nil }, false, true},
		"no response types listed":  {func(m *oauthex.AuthServerMeta) { m.ResponseTypesSupported = nil }, false, true},
		"no registration endpoint":  {func(m *oauthex.AuthServerMeta) { m.RegistrationEndpoint = "" }, false, true},
		"endpoints on another host": {func(m *oauthex.AuthServerMeta) { m.TokenEndpoint = "https://tokens.example.net/t" }, false, true},
	}
	for name, c := range cases {
		m := valid()
		c.edit(m)
		err := checkASMeta(m, issuer)
		if (err == nil) != c.ok || errors.Is(err, ErrSecurity) != c.security {
			t.Errorf("%s: err = %v, want ok=%v security=%v", name, err, c.ok, c.security)
		}
	}
}

func TestCheckCallback(t *testing.T) {
	const state, issuer = "the-state", "https://auth.example.com"
	q := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return v
	}
	cases := []struct {
		name        string
		query       url.Values
		issRequired bool
		code        string
		security    bool
		mention     string
	}{
		{"success with iss", q("code", "c1", "state", state, "iss", issuer), true, "c1", false, ""},
		{"success without iss when not advertised", q("code", "c1", "state", state), false, "c1", false, ""},
		{"matching iss when not advertised", q("code", "c1", "state", state, "iss", issuer), false, "c1", false, ""},
		{"wrong state", q("code", "c1", "state", "other"), false, "", true, ""},
		{"no state", q("code", "c1"), false, "", true, ""},
		{"state prefix", q("code", "c1", "state", "the-stat"), false, "", true, ""},
		{"missing iss when advertised", q("code", "c1", "state", state), true, "", true, ""},
		{"other iss", q("code", "c1", "state", state, "iss", "https://evil.example.com"), false, "", true, ""},
		{"empty iss", q("code", "c1", "state", state, "iss", ""), false, "", true, ""},
		{"wrong state beats error", q("error", "access_denied", "state", "other"), false, "", true, ""},
		{"denied", q("error", "access_denied", "state", state, "iss", issuer), true, "", false, "access_denied"},
		{"unprintable error code", q("error", "<script>", "state", state), false, "", false, "invalid error code"},
		{"no code", q("state", state), false, "", false, "no authorization code"},
	}
	for _, c := range cases {
		code, err := checkCallback(c.query, state, issuer, c.issRequired)
		switch {
		case code != c.code:
			t.Errorf("%s: code = %q, want %q", c.name, code, c.code)
		case errors.Is(err, ErrSecurity) != c.security:
			t.Errorf("%s: err = %v, want security=%v", c.name, err, c.security)
		case c.code == "" && err == nil:
			t.Errorf("%s: no error", c.name)
		case c.mention != "" && !strings.Contains(err.Error(), c.mention):
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.mention)
		case err != nil && strings.Contains(err.Error(), "<script>"):
			t.Errorf("%s: err = %v reflects the callback", c.name, err)
		}
	}
}

func TestBaseScopeFollowsMCPRemoteOrder(t *testing.T) {
	as := []string{"a", "b"}
	cases := []struct {
		challenged, prm []string
		registered      string
		as              []string
		want            []string
	}{
		{[]string{"c"}, []string{"p"}, "r", as, []string{"c"}},
		{nil, []string{"p"}, "r", as, []string{"p"}},
		{nil, []string{}, "r", as, []string{}},
		{nil, nil, "r s", as, []string{"r", "s"}},
		{nil, nil, "", as, as},
		{nil, nil, "", nil, []string{"openid", "email", "profile"}},
	}
	for _, c := range cases {
		if got := baseScope(c.challenged, c.prm, c.registered, c.as); !slices.Equal(got, c.want) {
			t.Errorf("baseScope(%v, %v, %q, %v) = %v, want %v", c.challenged, c.prm, c.registered, c.as, got, c.want)
		}
	}
}

func TestRequestTokenKeepsResponseBodiesOutOfErrors(t *testing.T) {
	cases := []struct {
		status    int
		body      string
		errorCode string
	}{
		{400, `{"error":"invalid_grant","error_description":"revoked"}`, "invalid_grant"},
		{401, `{"error":"invalid_client"}`, "invalid_client"},
		{500, `SECRET-BODY`, ""},
		{200, `{"access_token":"SECRET-BODY","token_type":"mac"}`, ""},
		{200, `{"token_type":"Bearer","refresh_token":"SECRET-BODY"}`, ""},
		{200, `SECRET-BODY`, ""},
		{200, `{"access_token":"SECRET-BODY","token_type":"bearer"}{"access_token":"other"}`, ""},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(c.status)
			io.WriteString(w, c.body)
		}))
		_, err := requestToken(t.Context(), srv.Client(), srv.URL, &clientInfo{ID: "id", AuthMethod: "none"}, url.Values{})
		srv.Close()
		var te *tokenError
		switch {
		case err == nil:
			t.Errorf("%d %s: no error", c.status, c.body)
		case strings.Contains(err.Error(), "SECRET-BODY"):
			t.Errorf("%d %s: error %q quotes the body", c.status, c.body, err)
		case errors.As(err, &te) != (c.errorCode != "") || (te != nil && te.code != c.errorCode):
			t.Errorf("%d %s: err = %#v, want OAuth error %q", c.status, c.body, err, c.errorCode)
		}
	}
}

func TestRequestTokenParsesResponse(t *testing.T) {
	var form url.Values
	var user, pass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		form = r.PostForm
		user, pass, _ = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"at","token_type":"bearer","expires_in":"3600","refresh_token":"rt","scope":"a b"}`)
	}))
	defer srv.Close()

	tok, err := requestToken(t.Context(), srv.Client(), srv.URL, &clientInfo{ID: "id:1", Secret: "s&2", AuthMethod: "client_secret_basic"}, url.Values{"grant_type": {"refresh_token"}})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Access != "at" || tok.Refresh != "rt" || tok.Scope != "a b" || time.Until(tok.Expiry) < 59*time.Minute {
		t.Errorf("token = %+v", tok)
	}
	if user != "id%3A1" || pass != "s%262" || form.Has("client_id") || form.Has("client_secret") {
		t.Errorf("basic auth %q:%q, form %v; want form-encoded credentials only in the header", user, pass, form)
	}

	if _, err := requestToken(t.Context(), srv.Client(), srv.URL, &clientInfo{ID: "id", Secret: "s", AuthMethod: "client_secret_post"}, url.Values{}); err != nil {
		t.Fatal(err)
	}
	if form.Get("client_id") != "id" || form.Get("client_secret") != "s" {
		t.Errorf("client_secret_post form = %v", form)
	}
}

type memStore map[string][]byte

func (m memStore) Load(key string) ([]byte, error) {
	if d, ok := m[key]; ok {
		return d, nil
	}
	return nil, os.ErrNotExist
}

func (m memStore) Save(key string, data []byte) error { m[key] = data; return nil }

func TestRejectedRequestWithoutReplayableBodyIsReturned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	s := NewSession(srv.Client(), Options{
		ServerURL: srv.URL,
		Store:     memStore{},
		OpenBrowser: func(string) error {
			t.Error("opened the browser")
			return errors.New("no")
		},
		Log: slog.New(slog.DiscardHandler),
	})
	c := NewClient(srv.Client(), s)
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		req, _ := http.NewRequest(method, srv.URL, io.NopCloser(strings.NewReader("{}")))
		if method == http.MethodDelete {
			req, _ = http.NewRequest(method, srv.URL, nil)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want the 401 as is", method, resp.StatusCode)
		}
	}
}

func TestGetJSONAcceptsOnlyOneDocumentWithinTheLimit(t *testing.T) {
	const doc = `{"issuer":"https://example.org"}`
	cases := map[string]struct {
		body string
		ok   bool
	}{
		"document":                {doc, true},
		"trailing whitespace":     {doc + " \r\n\t", true},
		"document at the limit":   {doc + strings.Repeat(" ", maxResponseBytes-len(doc)), true},
		"second document":         {doc + "{}", false},
		"trailing garbage":        {doc + "x", false},
		"document past the limit": {doc + strings.Repeat(" ", maxResponseBytes-len(doc)+1), false},
	}
	for name, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, c.body)
		}))
		var m oauthex.AuthServerMeta
		found, err := getJSON(t.Context(), srv.Client(), srv.URL, &m)
		srv.Close()
		if found != c.ok || (err == nil) != c.ok {
			t.Errorf("%s: getJSON = %v, %v; want ok=%v", name, found, err, c.ok)
		}
	}
}

func TestFetchASMetaWithoutMetadataFails(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	for _, issuer := range []string{srv.URL, srv.URL + "/tenant"} {
		if meta, err := fetchASMeta(t.Context(), srv.Client(), issuer); err == nil {
			t.Errorf("fetchASMeta(%s) = %+v, want an error", issuer, meta)
		}
	}
}

func TestMetadataURLsAreValidated(t *testing.T) {
	server, _ := url.Parse("https://mcp.example.com/mcp")
	check := map[string]func(bad string) error{
		"issuer": func(bad string) error {
			return checkASMeta(&oauthex.AuthServerMeta{Issuer: bad, AuthorizationEndpoint: "https://as.example/a", TokenEndpoint: "https://as.example/t"}, bad)
		},
		"authorization_endpoint": func(bad string) error {
			return checkASMeta(&oauthex.AuthServerMeta{Issuer: "https://as.example", AuthorizationEndpoint: bad, TokenEndpoint: "https://as.example/t"}, "https://as.example")
		},
		"token_endpoint": func(bad string) error {
			return checkASMeta(&oauthex.AuthServerMeta{Issuer: "https://as.example", AuthorizationEndpoint: "https://as.example/a", TokenEndpoint: bad}, "https://as.example")
		},
		"registration_endpoint": func(bad string) error {
			return checkASMeta(&oauthex.AuthServerMeta{Issuer: "https://as.example", AuthorizationEndpoint: "https://as.example/a", TokenEndpoint: "https://as.example/t", RegistrationEndpoint: bad}, "https://as.example")
		},
		"authorization_servers": func(bad string) error {
			return checkPRM(server, &oauthex.ProtectedResourceMetadata{Resource: server.String(), AuthorizationServers: []string{bad}})
		},
		"resource_metadata": func(bad string) error {
			offline := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, errors.New("offline") }}}
			_, err := fetchPRM(t.Context(), offline, server, bad)
			return err
		},
	}
	for field, check := range check {
		for _, bad := range []string{
			"https://as.example:65536/x",
			"https://as.example:0/x",
			"https://as.example:/x",
			"https:///x",
			"https://user@as.example/x",
			"https://as.example/x#",
			"http://as.example/x?client_secret=TEST_SECRET",
		} {
			err := check(bad)
			switch {
			case err == nil:
				t.Errorf("%s %s: accepted", field, bad)
			case strings.Contains(err.Error(), "TEST_SECRET"):
				t.Errorf("%s %s: error %q quotes the query", field, bad, err)
			case !strings.Contains(err.Error(), field):
				t.Errorf("%s %s: error %q does not name the field", field, bad, err)
			}
		}
	}
	withQuery := &oauthex.AuthServerMeta{Issuer: "https://as.example", AuthorizationEndpoint: "https://as.example:8443/a?tenant=1", TokenEndpoint: "https://as.example/t?v=2"}
	if err := checkASMeta(withQuery, withQuery.Issuer); err != nil {
		t.Errorf("endpoints with a port and a query: %v", err)
	}
}

func TestCallbackResultWinsOverCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 100 {
		cb := &callback{result: make(chan callbackResult, 1)}
		cb.result <- callbackResult{err: ErrSecurity}
		if _, err := cb.wait(ctx, time.Minute); !errors.Is(err, ErrSecurity) {
			t.Fatalf("wait = %v, want the callback's ErrSecurity", err)
		}
	}
}
