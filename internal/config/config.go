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

const FileName = "mcp-bridge-config.json"

// ExeDir returns the directory of the running executable, with symlinks
// resolved.
func ExeDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	return filepath.Dir(exe), nil
}

// DefaultPath returns the config file to read when no path is given: FileName
// in the executable's directory if it exists, and otherwise FileName in the
// user's home directory. A file that exists but cannot be read still wins, so
// Load reports it instead of the bridge reading another file. So does a
// symlink whose target is missing.
func DefaultPath() (string, error) {
	exeDir, _ := ExeDir()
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
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		searched = append(searched, path)
	}
	return "", fmt.Errorf("no config file: searched %s", strings.Join(searched, " and "))
}

// DataDir returns <exe dir>/mcp-bridge-data/<user id>/, creating it with
// access restricted to the current user. The user id is the current user's
// SID on Windows and the numeric uid elsewhere. Every call restricts the
// directory again, even when it already exists. It refuses a directory that
// is a link or junction, or that another user owns, before it changes any
// permissions.
func DataDir(exeDir string) (string, error) {
	id, err := userID()
	if err != nil {
		return "", fmt.Errorf("cannot create data directory in %s: current user: %w", exeDir, err)
	}
	dir := filepath.Join(exeDir, "mcp-bridge-data", id)
	if err := makeUserDir(dir); err != nil {
		return "", fmt.Errorf("cannot create data directory %s: %w", dir, err)
	}
	return dir, nil
}

func makeUserDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode().Type() != fs.ModeDir {
		return errors.New("it is a link, not a directory")
	}
	if err := checkOwner(dir, fi); err != nil {
		return err
	}
	return restrictToUser(dir)
}

// Transport is how the bridge talks to the server.
type Transport string

const (
	// TransportAuto tries Streamable HTTP and falls back to legacy SSE when
	// the server answers initialize with a 4xx other than 401 or 403.
	TransportAuto           Transport = "auto"
	TransportStreamableHTTP Transport = "streamable-http"
	// TransportSSE is the HTTP+SSE transport of MCP 2024-11-05.
	TransportSSE Transport = "sse"
)

type Config struct {
	serverURL             *url.URL
	caFile                string
	rootCAs               *x509.CertPool
	clientMetadataURL     string
	transport             Transport
	insecureSkipTLSVerify bool
	headers               map[string]string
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

// Headers returns the extra headers to send to the MCP server, keyed by
// canonical name, or nil when the config has none.
func (c Config) Headers() map[string]string { return c.headers }

// Transport returns the configured transport, TransportAuto by default.
func (c Config) Transport() Transport { return c.transport }

// InsecureSkipTLSVerify reports whether the bridge accepts any server
// certificate, false by default.
func (c Config) InsecureSkipTLSVerify() bool { return c.insecureSkipTLSVerify }

// Load reads and validates the JSON configuration at path. Keys must match
// exactly, because encoding/json would otherwise accept "SERVER_URL" for
// "server_url". Unknown keys, trailing data, and invalid server URLs are
// errors. A relative ca_file is relative to the config file's directory.
func Load(path string) (Config, error) {
	data, err := readTextFile(path)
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
		case "headers":
			if cfg.headers, err = parseHeaders(raw); err != nil {
				return Config{}, fmt.Errorf("%s: headers: %w", path, err)
			}
		case "insecure_skip_tls_verify":
			var value *bool
			if err := json.Unmarshal(raw, &value); err != nil || value == nil {
				return Config{}, fmt.Errorf("%s: insecure_skip_tls_verify must be true or false", path)
			}
			cfg.insecureSkipTLSVerify = *value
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

// readTextFile reads a user-edited file and drops one leading UTF-8 byte
// order mark, which PowerShell 5 and some editors write. A UTF-16 file, from
// PowerShell 5's `>` or Out-File without -Encoding, cannot be salvaged that
// way, so its error names the encoding instead of the parse that failed.
func readTextFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}) {
		return nil, fmt.Errorf("%s: file is UTF-16; save it as UTF-8", path)
	}
	return bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), nil
}

// decodeObject walks tokens because encoding/json silently keeps the last of
// repeated keys.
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
	data, err := readTextFile(path)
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

// ParseHTTPSURL accepts an absolute https URL with a host, a port of
// 1-65535 if it has one, no user info, and no fragment. A query is allowed.
// Its errors never quote raw.
func ParseHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.Unwrap(err) // the *url.Error quotes raw
	case u.Scheme != "https":
		return nil, errors.New("scheme must be https")
	case u.Opaque != "":
		return nil, errors.New("must be hierarchical")
	case u.Hostname() == "":
		return nil, errors.New("missing host")
	case strings.HasSuffix(u.Host, ":") || !validPort(u.Port()):
		return nil, errors.New("port must be 1-65535")
	case u.User != nil:
		return nil, errors.New("user info is not allowed")
	case strings.Contains(raw, "#"):
		return nil, errors.New("fragment is not allowed")
	}
	return u, nil
}

// ErrInvalidServerURL is wrapped by every ParseServerURL failure.
var ErrInvalidServerURL = errors.New("invalid server URL")

// ParseServerURL accepts what ParseHTTPSURL accepts, without a query. The
// URL names the saved sign-in, so it returns one spelling for each server:
// the host in lower case, without the default port.
func ParseServerURL(raw string) (*url.URL, error) {
	u, err := ParseHTTPSURL(raw)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrInvalidServerURL, err)
	case u.RawQuery != "" || u.ForceQuery:
		return nil, fmt.Errorf("%w: query is not allowed", ErrInvalidServerURL)
	}
	u.Host = strings.TrimSuffix(asciiLower(u.Host), ":443")
	return u, nil
}

// asciiLower exists because strings.ToLower maps "İ.example" to
// "i.example", a different host.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// ErrInvalidClientMetadataURL is wrapped by every ParseClientMetadataURL
// failure.
var ErrInvalidClientMetadataURL = errors.New("invalid client metadata URL")

// ParseClientMetadataURL accepts a URL that can serve as an OAuth client ID
// metadata document: what ParseHTTPSURL accepts, with a path other than "/"
// and no "." or ".." path segments.
func ParseClientMetadataURL(raw string) (*url.URL, error) {
	u, err := ParseHTTPSURL(raw)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrInvalidClientMetadataURL, err)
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
