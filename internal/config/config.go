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
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// FileName is the name of the config file.
const FileName = "mcp-bridge-config.json"

var appDir = filepath.Join("ExampleCo", "McpBridge")

// DefaultPath returns the config file to read when no path is given: FileName
// in the executable's directory if it exists, and otherwise FileName in the
// user's home directory. A file that exists but cannot be read still wins, so
// Load reports it instead of the bridge reading another file.
func DefaultPath() (string, error) {
	var exeDir string
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			exeDir = filepath.Dir(exe)
		}
	}
	home, _ := os.UserHomeDir()
	return find(exeDir, home)
}

func find(exeDir, home string) (string, error) {
	var searched []string
	for _, dir := range []string{exeDir, home} {
		if dir == "" {
			continue
		}
		path := filepath.Join(dir, FileName)
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		searched = append(searched, path)
	}
	return "", fmt.Errorf("no config file: searched %s", strings.Join(searched, " and "))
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

// Transport is how the bridge talks to the server.
type Transport string

const (
	// TransportAuto tries Streamable HTTP and falls back to legacy SSE when
	// the server refuses initialize with 404 or 405.
	TransportAuto           Transport = "auto"
	TransportStreamableHTTP Transport = "streamable-http"
	// TransportSSE is the HTTP+SSE transport of MCP 2024-11-05.
	TransportSSE Transport = "sse"
)

type Config struct {
	serverURL         *url.URL
	caFile            string
	rootCAs           *x509.CertPool
	clientMetadataURL string
	transport         Transport
}

// ServerURL returns the validated server URL.
func (c Config) ServerURL() *url.URL { return c.serverURL }

// CAFile returns the path of the ca_file bundle, or "" when the config has
// none.
func (c Config) CAFile() string { return c.caFile }

// RootCAs returns the operating system's trust store plus the certificates in
// ca_file, or nil when the config has no ca_file.
func (c Config) RootCAs() *x509.CertPool { return c.rootCAs }

// ClientMetadataURL returns the validated client ID metadata document URL,
// or "" when the config has none.
func (c Config) ClientMetadataURL() string { return c.clientMetadataURL }

// Transport returns the configured transport, TransportAuto by default.
func (c Config) Transport() Transport { return c.transport }

// Load reads and validates the JSON configuration at path. Keys must match
// exactly, because encoding/json would otherwise accept "SERVER_URL" for
// "server_url". Unknown keys, trailing data, and invalid server URLs are
// errors. A relative ca_file is relative to the config file's directory.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	fields, err := decodeObject(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	var cfg Config
	var serverURL string
	var caFile *string
	transport := TransportAuto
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
		case "client_metadata_url":
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return Config{}, fmt.Errorf("%s: client_metadata_url: %w", path, err)
			}
			u, err := ParseClientMetadataURL(s)
			if err != nil {
				return Config{}, fmt.Errorf("%s: client_metadata_url: %w", path, err)
			}
			cfg.clientMetadataURL = u.String()
		case "transport":
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				return Config{}, fmt.Errorf("%s: transport: %w", path, err)
			}
			switch transport = Transport(value); transport {
			case TransportAuto, TransportStreamableHTTP, TransportSSE:
			default:
				return Config{}, fmt.Errorf("%s: transport must be %q, %q, or %q", path, TransportAuto, TransportStreamableHTTP, TransportSSE)
			}
		default:
			return Config{}, fmt.Errorf("%s: unknown key %q", path, key)
		}
	}
	u, err := ParseServerURL(serverURL)
	if err != nil {
		return Config{}, fmt.Errorf("%s: server_url: %w", path, err)
	}
	cfg.serverURL = u
	cfg.transport = transport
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

// decodeObject decodes one JSON object. It rejects a repeated key, which a
// map would collapse to its last value, and trailing data.
func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		fields[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return fields, nil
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

// ErrInvalidClientMetadataURL is wrapped by every ParseClientMetadataURL
// failure.
var ErrInvalidClientMetadataURL = errors.New("invalid client metadata URL")

// ParseClientMetadataURL accepts a URL that can serve as an OAuth client ID
// metadata document: https, a host, a path other than "/", no user info, no
// fragment, and no "." or ".." path segments. A query is allowed.
func ParseClientMetadataURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientMetadataURL, err)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w: scheme must be https", ErrInvalidClientMetadataURL)
	case u.Opaque != "" || u.Hostname() == "":
		return nil, fmt.Errorf("%w: missing host", ErrInvalidClientMetadataURL)
	case strings.HasSuffix(u.Host, ":") || !validPort(u.Port()):
		return nil, fmt.Errorf("%w: port must be 1-65535", ErrInvalidClientMetadataURL)
	case u.User != nil:
		return nil, fmt.Errorf("%w: user info is not allowed", ErrInvalidClientMetadataURL)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return nil, fmt.Errorf("%w: fragment is not allowed", ErrInvalidClientMetadataURL)
	case u.Path == "" || u.Path == "/":
		return nil, fmt.Errorf("%w: path is required", ErrInvalidClientMetadataURL)
	case slices.ContainsFunc(strings.Split(u.Path, "/"), func(s string) bool { return s == "." || s == ".." }):
		return nil, fmt.Errorf("%w: dot path segments are not allowed", ErrInvalidClientMetadataURL)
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
