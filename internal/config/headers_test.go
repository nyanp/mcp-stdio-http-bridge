package config

import (
	"maps"
	"strings"
	"testing"
)

func TestLoadHeaders(t *testing.T) {
	t.Setenv("MCP_BRIDGE_TEST_TOKEN", "s3cret")
	t.Setenv("MCP_BRIDGE_TEST_TENANT", "acme")
	t.Setenv("MCP_BRIDGE_TEST_EMPTY", "")

	cfg, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp"}`))
	if err != nil || cfg.Headers() != nil {
		t.Errorf("default Headers = %v, %v, want nil", cfg.Headers(), err)
	}
	for name, body := range map[string]string{
		"none":  `{"server_url":"https://a.example/mcp"}`,
		"empty": `{"server_url":"https://a.example/mcp","headers":{}}`,
	} {
		cfg, err := Load(writeFile(t, body))
		if err != nil || cfg.Headers() != nil {
			t.Errorf("%s: Headers = %v, %v, want nil", name, cfg.Headers(), err)
		}
	}

	for name, tc := range map[string]struct {
		body string
		want map[string]string
	}{
		"one header": {
			`{"headers":{"X-Tenant":"acme"}}`,
			map[string]string{"X-Tenant": "acme"},
		},
		"names are canonical": {
			`{"headers":{"x-tenant-ID":"acme","authorization":"Bearer static"}}`,
			map[string]string{"X-Tenant-Id": "acme", "Authorization": "Bearer static"},
		},
		"authorization and cookie are allowed": {
			`{"headers":{"Authorization":"Bearer static","Cookie":"tenant=acme"}}`,
			map[string]string{"Authorization": "Bearer static", "Cookie": "tenant=acme"},
		},
		"environment variable": {
			`{"headers":{"Authorization":"Bearer ${MCP_BRIDGE_TEST_TOKEN}"}}`,
			map[string]string{"Authorization": "Bearer s3cret"},
		},
		"two placeholders": {
			`{"headers":{"X-Tenant":"${MCP_BRIDGE_TEST_TENANT}/${MCP_BRIDGE_TEST_TOKEN}"}}`,
			map[string]string{"X-Tenant": "acme/s3cret"},
		},
		"only ${} expands": {
			`{"headers":{"X-Tenant":"$MCP_BRIDGE_TEST_TENANT %TENANT% $(id)"}}`,
			map[string]string{"X-Tenant": "$MCP_BRIDGE_TEST_TENANT %TENANT% $(id)"},
		},
		"token characters in a name": {
			`{"headers":{"X_tenant.id~9":"acme"}}`,
			map[string]string{"X_tenant.id~9": "acme"},
		},
	} {
		cfg, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp",`+strings.TrimPrefix(tc.body, "{")))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !maps.Equal(cfg.Headers(), tc.want) {
			t.Errorf("%s: Headers = %v, want %v", name, cfg.Headers(), tc.want)
		}
	}

	for name, body := range map[string]string{
		"not an object":           `{"headers":["X-Tenant: acme"]}`,
		"a string":                `{"headers":"X-Tenant: acme"}`,
		"null":                    `{"headers":null}`,
		"a number":                `{"headers":1}`,
		"key case":                `{"Headers":{"X-Tenant":"acme"}}`,
		"twice":                   `{"headers":{"X-Tenant":"acme"},"headers":{"X-Tenant":"other"}}`,
		"number value":            `{"headers":{"X-Tenant":1}}`,
		"null value":              `{"headers":{"X-Tenant":null}}`,
		"empty value":             `{"headers":{"X-Tenant":""}}`,
		"object value":            `{"headers":{"X-Tenant":{"a":"b"}}}`,
		"array value":             `{"headers":{"X-Tenant":["a"]}}`,
		"same name twice":         `{"headers":{"X-Tenant":"a","X-Tenant":"b"}}`,
		"same name in other case": `{"headers":{"X-Tenant":"a","x-tenant":"b"}}`,
		"empty name":              `{"headers":{"":"acme"}}`,
		"space in name":           `{"headers":{"X Tenant":"acme"}}`,
		"colon in name":           `{"headers":{"X-Tenant:":"acme"}}`,
		"non-ascii name":          `{"headers":{"X-Tenänt":"acme"}}`,
		"newline in name":         `{"headers":{"X-Tenant\n":"acme"}}`,
		"host":                    `{"headers":{"Host":"other.example"}}`,
		"content-type":            `{"headers":{"content-type":"text/plain"}}`,
		"content-length":          `{"headers":{"Content-Length":"3"}}`,
		"transfer-encoding":       `{"headers":{"Transfer-Encoding":"chunked"}}`,
		"connection":              `{"headers":{"Connection":"close"}}`,
		"keep-alive":              `{"headers":{"Keep-Alive":"timeout=5"}}`,
		"te":                      `{"headers":{"TE":"trailers"}}`,
		"trailer":                 `{"headers":{"Trailer":"X-A"}}`,
		"upgrade":                 `{"headers":{"Upgrade":"websocket"}}`,
		"proxy-authorization":     `{"headers":{"Proxy-Authorization":"Basic x"}}`,
		"proxy-authenticate":      `{"headers":{"Proxy-Authenticate":"Basic"}}`,
		"proxy-connection":        `{"headers":{"Proxy-Connection":"close"}}`,
		"any proxy- header":       `{"headers":{"pRoXy-Status":"x"}}`,
		"accept":                  `{"headers":{"Accept":"application/json"}}`,
		"accept-encoding":         `{"headers":{"Accept-Encoding":"br"}}`,
		"session id":              `{"headers":{"Mcp-Session-Id":"s1"}}`,
		"protocol version":        `{"headers":{"MCP-PROTOCOL-VERSION":"2025-06-18"}}`,
		"last event id":           `{"headers":{"Last-Event-ID":"42"}}`,
		"newline in a value":      `{"headers":{"X-Tenant":"acme\nX-Admin: 1"}}`,
		"carriage return":         `{"headers":{"X-Tenant":"acme\r"}}`,
		"nul":                     `{"headers":{"X-Tenant":"ac\u0000me"}}`,
		"delete":                  `{"headers":{"X-Tenant":"ac\u007fme"}}`,
		"leading space":           `{"headers":{"X-Tenant":" acme"}}`,
		"trailing space":          `{"headers":{"X-Tenant":"acme "}}`,
		"trailing tab":            `{"headers":{"X-Tenant":"acme\t"}}`,
		"unset variable":          `{"headers":{"Authorization":"Bearer ${MCP_BRIDGE_TEST_MISSING}"}}`,
		"empty variable":          `{"headers":{"Authorization":"Bearer ${MCP_BRIDGE_TEST_EMPTY}"}}`,
		"no variable name":        `{"headers":{"Authorization":"Bearer ${}"}}`,
	} {
		if _, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp",`+strings.TrimPrefix(body, "{"))); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

// TestLoadHeadersErrorsKeepValuesSecret guards the rule that a header value
// is a credential, in the one place that formats one.
func TestLoadHeadersErrorsKeepValuesSecret(t *testing.T) {
	t.Setenv("MCP_BRIDGE_TEST_TOKEN", "topsecret\n")
	for name, body := range map[string]string{
		"from the file":        `{"headers":{"Authorization":"Bearer topsecret\n"}}`,
		"from the environment": `{"headers":{"Authorization":"Bearer ${MCP_BRIDGE_TEST_TOKEN}"}}`,
	} {
		_, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp",`+strings.TrimPrefix(body, "{")))
		if err == nil {
			t.Fatalf("%s: Load succeeded, want error", name)
		}
		if strings.Contains(err.Error(), "topsecret") {
			t.Errorf("%s: error quotes the value: %v", name, err)
		}
	}
}
