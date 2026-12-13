// Package config loads and validates the bridge configuration file.
package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var appDir = filepath.Join("ExampleCo", "McpBridge")

// DefaultPath returns the per-user config path if that file exists, and the
// machine-wide path otherwise.
func DefaultPath() string {
	user := filepath.Join(localAppData(), appDir, "config.json")
	if _, err := os.Stat(user); err == nil {
		return user
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, appDir, "config.json")
	}
	return user
}

// DefaultLogPath returns the per-user log file path.
func DefaultLogPath() string {
	return filepath.Join(localAppData(), appDir, "logs", "mcp-bridge.log")
}

func localAppData() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return d
	}
	return "."
}

type Config struct {
	serverURL *url.URL
	caFile    string
	rootCAs   *x509.CertPool
}

// ServerURL returns the validated server URL.
func (c Config) ServerURL() *url.URL { return c.serverURL }

// CAFile returns the path of the ca_file bundle, or "" when the config has
// none.
func (c Config) CAFile() string { return c.caFile }

// RootCAs returns the operating system's trust store plus the certificates in
// ca_file, or nil when the config has no ca_file.
func (c Config) RootCAs() *x509.CertPool { return c.rootCAs }

// Load reads and validates the JSON configuration at path. Keys must match
// exactly, because encoding/json would otherwise accept "SERVER_URL" for
// "server_url". Unknown keys, trailing data, and invalid server URLs are
// errors. A relative ca_file is relative to the config file's directory.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("%s: trailing data after JSON object", path)
	}
	var serverURL string
	var caFile *string
	for key, raw := range fields {
		switch key {
		case "server_url":
			if err := json.Unmarshal(raw, &serverURL); err != nil {
				return Config{}, fmt.Errorf("%s: server_url: %w", path, err)
			}
		case "ca_file":
			if err := json.Unmarshal(raw, &caFile); err != nil {
				return Config{}, fmt.Errorf("%s: ca_file: %w", path, err)
			}
			if caFile == nil || *caFile == "" {
				return Config{}, fmt.Errorf("%s: ca_file must be a file path", path)
			}
		default:
			return Config{}, fmt.Errorf("%s: unknown key %q", path, key)
		}
	}
	u, err := ParseServerURL(serverURL)
	if err != nil {
		return Config{}, fmt.Errorf("%s: server_url: %w", path, err)
	}
	cfg := Config{serverURL: u}
	if caFile != nil {
		cfg.caFile = *caFile
		if !filepath.IsAbs(cfg.caFile) {
			cfg.caFile = filepath.Join(filepath.Dir(path), cfg.caFile)
		}
		if cfg.rootCAs, err = loadRootCAs(cfg.caFile); err != nil {
			return Config{}, fmt.Errorf("%s: ca_file: %w", path, err)
		}
	}
	return cfg, nil
}

var pemBegin = []byte("-----BEGIN ")

func loadRootCAs(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	rest := bytes.TrimSpace(data)
	if len(rest) == 0 {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	for n := 1; len(rest) > 0; n++ {
		block, next := pem.Decode(rest)
		if block == nil || !bytes.HasPrefix(rest, pemBegin) || bytes.Count(rest[:len(rest)-len(next)], pemBegin) != 1 ||
			block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return nil, fmt.Errorf("%s: block %d is not a PEM CERTIFICATE block", path, n)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", path, n, err)
		}
		pool.AddCert(cert)
		rest = bytes.TrimSpace(next)
	}
	return pool, nil
}

// ErrInvalidServerURL is wrapped by every ParseServerURL failure.
var ErrInvalidServerURL = errors.New("invalid server URL")

// ParseServerURL accepts an absolute https URL with a host, an optional port,
// and an optional path. It rejects user info, query strings, fragments, and
// any other scheme.
func ParseServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidServerURL, err)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w: scheme must be https", ErrInvalidServerURL)
	case u.Opaque != "":
		return nil, fmt.Errorf("%w: must be hierarchical", ErrInvalidServerURL)
	case u.Hostname() == "":
		return nil, fmt.Errorf("%w: missing host", ErrInvalidServerURL)
	case strings.HasSuffix(u.Host, ":") || !validPort(u.Port()):
		return nil, fmt.Errorf("%w: port must be 1-65535", ErrInvalidServerURL)
	case u.User != nil:
		return nil, fmt.Errorf("%w: user info is not allowed", ErrInvalidServerURL)
	case u.RawQuery != "" || u.ForceQuery:
		return nil, fmt.Errorf("%w: query is not allowed", ErrInvalidServerURL)
	case u.Fragment != "" || u.RawFragment != "" || bytes.ContainsRune([]byte(raw), '#'):
		return nil, fmt.Errorf("%w: fragment is not allowed", ErrInvalidServerURL)
	}
	return u, nil
}

func validPort(p string) bool {
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}
