package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParseServerURL(t *testing.T) {
	valid := []string{
		"https://customer.example.com/mcp",
		"https://customer.example.com:8443/mcp",
		"https://customer.example.com",
		"https://127.0.0.1:9000/a/b",
		"HTTPS://customer.example.com/mcp",
	}
	for _, raw := range valid {
		if _, err := ParseServerURL(raw); err != nil {
			t.Errorf("ParseServerURL(%q) = %v, want ok", raw, err)
		}
	}
	invalid := []string{
		"",
		"http://customer.example.com/mcp",
		"ftp://customer.example.com/mcp",
		"customer.example.com/mcp",
		"/mcp",
		"https:///mcp",
		"https://user:pass@customer.example.com/mcp",
		"https://user@customer.example.com/mcp",
		"https://customer.example.com/mcp?x=1",
		"https://customer.example.com/mcp?",
		"https://customer.example.com/mcp#frag",
		"https://customer.example.com/mcp#",
		"https:opaque",
		"https://customer.example.com:port/mcp",
		"https://customer.example.com:99999/mcp",
		"https://customer.example.com:0/mcp",
		"https://customer.example.com:/mcp",
	}
	for _, raw := range invalid {
		if _, err := ParseServerURL(raw); !errors.Is(err, ErrInvalidServerURL) {
			t.Errorf("ParseServerURL(%q) = %v, want ErrInvalidServerURL", raw, err)
		}
	}
}

func TestLoad(t *testing.T) {
	write := func(t *testing.T, body string) string {
		p := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := Load(write(t, `{"server_url":"https://customer.example.com/mcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ServerURL().String(); got != "https://customer.example.com/mcp" {
		t.Errorf("ServerURL = %q", got)
	}
	for name, body := range map[string]string{
		"unknown field": `{"server_url":"https://a.example/mcp","extra":1}`,
		"trailing data": `{"server_url":"https://a.example/mcp"}{}`,
		"http url":      `{"server_url":"http://a.example/mcp"}`,
		"missing url":   `{}`,
		"not json":      `server_url=https://a.example`,
		"case variant":  `{"server_url":"https://a.example/mcp","SERVER_URL":"https://b.example/mcp"}`,
		"upper key":     `{"SERVER_URL":"https://a.example/mcp"}`,
		"trailing ]":    `{"server_url":"https://a.example/mcp"}]`,
		"array":         `["https://a.example/mcp"]`,
		"null url":      `{"server_url":null}`,
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: err = %v, want ErrNotExist", err)
	}
}
