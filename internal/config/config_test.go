package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseServerURL(t *testing.T) {
	valid := map[string]string{
		"https://customer.example.com/mcp":      "https://customer.example.com/mcp",
		"https://customer.example.com:8443/mcp": "https://customer.example.com:8443/mcp",
		"https://customer.example.com":          "https://customer.example.com",
		"https://127.0.0.1:9000/a/b":            "https://127.0.0.1:9000/a/b",
		"HTTPS://customer.example.com/mcp":      "https://customer.example.com/mcp",
		"https://MCP.Example.COM/MCP":           "https://mcp.example.com/MCP",
		"https://mcp.example.com:443/mcp":       "https://mcp.example.com/mcp",
		"https://[::1]:443/mcp":                 "https://[::1]/mcp",
		"https://mcp.example.com:4443/mcp":      "https://mcp.example.com:4443/mcp",
		"https://mcp.example.com/a%2Fb":         "https://mcp.example.com/a%2Fb",
	}
	for raw, want := range valid {
		if u, err := ParseServerURL(raw); err != nil || u.String() != want {
			t.Errorf("ParseServerURL(%q) = %v, %v; want %s", raw, u, err, want)
		}
	}
	if u, err := ParseServerURL("https://İ.example.com/mcp"); err != nil || u.Hostname() != "İ.example.com" {
		t.Errorf("ParseServerURL changed a non-ASCII host: %v, %v", u, err)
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
	cfg, err := Load(writeFile(t, `{"server_url":"https://customer.example.com/mcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ServerURL().String(); got != "https://customer.example.com/mcp" {
		t.Errorf("ServerURL = %q", got)
	}
	if cfg.Transport() != TransportAuto {
		t.Errorf("default Transport = %q, want auto", cfg.Transport())
	}
	for _, tr := range []Transport{TransportAuto, TransportStreamableHTTP, TransportSSE} {
		cfg, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp","transport":"`+string(tr)+`"}`))
		if err != nil || cfg.Transport() != tr {
			t.Errorf("transport %q: Load = %q, %v", tr, cfg.Transport(), err)
		}
	}
	for name, body := range map[string]string{
		"transport unknown":          `{"server_url":"https://a.example/mcp","transport":"http"}`,
		"transport case":             `{"server_url":"https://a.example/mcp","transport":"SSE"}`,
		"transport empty":            `{"server_url":"https://a.example/mcp","transport":""}`,
		"transport null":             `{"server_url":"https://a.example/mcp","transport":null}`,
		"transport number":           `{"server_url":"https://a.example/mcp","transport":1}`,
		"transport key case":         `{"server_url":"https://a.example/mcp","Transport":"sse"}`,
		"transport twice, bad first": `{"server_url":"https://a.example/mcp","transport":42,"transport":"sse"}`,
		"server_url twice":           `{"server_url":"https://a.example/mcp","server_url":"https://b.example/mcp"}`,
		"transport twice":            `{"server_url":"https://a.example/mcp","transport":"sse","transport":"bogus"}`,
		"unknown field":              `{"server_url":"https://a.example/mcp","extra":1}`,
		"trailing data":              `{"server_url":"https://a.example/mcp"}{}`,
		"http url":                   `{"server_url":"http://a.example/mcp"}`,
		"missing url":                `{}`,
		"not json":                   `server_url=https://a.example`,
		"case variant":               `{"server_url":"https://a.example/mcp","SERVER_URL":"https://b.example/mcp"}`,
		"upper key":                  `{"SERVER_URL":"https://a.example/mcp"}`,
		"trailing ]":                 `{"server_url":"https://a.example/mcp"}]`,
		"array":                      `["https://a.example/mcp"]`,
		"null url":                   `{"server_url":null}`,
	} {
		if _, err := Load(writeFile(t, body)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: err = %v, want ErrNotExist", err)
	}

	cfg, err = Load(writeFile(t, `{"server_url":"https://a.example/mcp","client_metadata_url":"https://a.example/clients/bridge.json"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ClientMetadataURL(); got != "https://a.example/clients/bridge.json" {
		t.Errorf("ClientMetadataURL = %q", got)
	}
	for name, body := range map[string]string{
		"http":  `{"server_url":"https://a.example/mcp","client_metadata_url":"http://a.example/c.json"}`,
		"empty": `{"server_url":"https://a.example/mcp","client_metadata_url":""}`,
		"null":  `{"server_url":"https://a.example/mcp","client_metadata_url":null}`,
	} {
		if _, err := Load(writeFile(t, body)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestLoadInsecureSkipTLSVerify(t *testing.T) {
	cfg, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp"}`))
	if err != nil || cfg.InsecureSkipTLSVerify() {
		t.Errorf("default InsecureSkipTLSVerify = %v, %v, want false", cfg.InsecureSkipTLSVerify(), err)
	}
	for _, want := range []bool{true, false} {
		cfg, err := Load(writeFile(t, fmt.Sprintf(`{"server_url":"https://a.example/mcp","insecure_skip_tls_verify":%t}`, want)))
		if err != nil || cfg.InsecureSkipTLSVerify() != want {
			t.Errorf("%t: InsecureSkipTLSVerify = %v, %v", want, cfg.InsecureSkipTLSVerify(), err)
		}
	}
	for name, body := range map[string]string{
		"string":   `{"server_url":"https://a.example/mcp","insecure_skip_tls_verify":"true"}`,
		"number":   `{"server_url":"https://a.example/mcp","insecure_skip_tls_verify":1}`,
		"null":     `{"server_url":"https://a.example/mcp","insecure_skip_tls_verify":null}`,
		"key case": `{"server_url":"https://a.example/mcp","Insecure_Skip_TLS_Verify":true}`,
		"twice":    `{"server_url":"https://a.example/mcp","insecure_skip_tls_verify":true,"insecure_skip_tls_verify":false}`,
	} {
		if _, err := Load(writeFile(t, body)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestLoadByteOrderMark(t *testing.T) {
	cfg, err := Load(writeFile(t, utf8BOM+`{"server_url":"https://a.example/mcp"}`))
	if err != nil || cfg.ServerURL().String() != "https://a.example/mcp" {
		t.Errorf("a UTF-8 mark: Load = %v, %v", cfg.ServerURL(), err)
	}
	for name, body := range map[string]string{
		"two marks": utf8BOM + utf8BOM + `{"server_url":"https://a.example/mcp"}`,
		"mark only": utf8BOM,
	} {
		if _, err := Load(writeFile(t, body)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
	for name, body := range map[string]string{
		"UTF-16LE": utf16(`{"server_url":"https://a.example/mcp"}`, true),
		"UTF-16BE": utf16(`{"server_url":"https://a.example/mcp"}`, false),
	} {
		_, err := Load(writeFile(t, body))
		if err == nil || !strings.Contains(err.Error(), "save it as UTF-8") {
			t.Errorf("%s: Load = %v, want an error asking for UTF-8", name, err)
		}
	}
}

func TestParseClientMetadataURL(t *testing.T) {
	for _, raw := range []string{
		"https://example.com/mcp-bridge/client.json",
		"https://example.com:8443/c",
		"https://example.com/c?v=2",
	} {
		if _, err := ParseClientMetadataURL(raw); err != nil {
			t.Errorf("ParseClientMetadataURL(%q) = %v, want ok", raw, err)
		}
	}
	for _, raw := range []string{
		"",
		"http://example.com/client.json",
		"https://example.com",
		"https://example.com/",
		"https://user@example.com/client.json",
		"https://example.com/client.json#x",
		"https://example.com/client.json#",
		"https://example.com/a/../client.json",
		"https://example.com/./client.json",
		"https://example.com/a/%2e%2e/client.json",
		"https:///client.json",
		"https://example.com:0/client.json",
	} {
		if _, err := ParseClientMetadataURL(raw); !errors.Is(err, ErrInvalidClientMetadataURL) {
			t.Errorf("ParseClientMetadataURL(%q) = %v, want ErrInvalidClientMetadataURL", raw, err)
		}
	}
}

func TestLoadCAFile(t *testing.T) {
	ca, caPEM := newCA(t)
	_, otherPEM := newCA(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	badCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	load := func(t *testing.T, caFile string, bundle []byte) (Config, error) {
		dir := t.TempDir()
		if bundle != nil {
			if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "certs", "ca.pem"), bundle, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfgPath := filepath.Join(dir, "config.json")
		body := fmt.Appendf(nil, `{"server_url":"https://a.example/mcp","ca_file":%q}`, caFile)
		if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(cfgPath)
	}

	t.Run("relative to the config directory", func(t *testing.T) {
		cfg, err := load(t, filepath.Join("certs", "ca.pem"), append(append(append([]byte("\n"), otherPEM...), caPEM...), "\r\n"...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(cfg.CAFile()); err != nil || !filepath.IsAbs(cfg.CAFile()) {
			t.Errorf("CAFile = %q (%v), want the absolute path of the bundle", cfg.CAFile(), err)
		}
		if _, err := ca.Verify(x509.VerifyOptions{Roots: cfg.RootCAs()}); err != nil {
			t.Errorf("the bundle's CA is not trusted: %v", err)
		}
	})

	t.Run("absent", func(t *testing.T) {
		cfg, err := Load(writeFile(t, `{"server_url":"https://a.example/mcp"}`))
		if err != nil || cfg.RootCAs() != nil || cfg.CAFile() != "" {
			t.Errorf("Load = %v, %v, %q; want no pool and no ca_file", err, cfg.RootCAs(), cfg.CAFile())
		}
	})

	t.Run("byte order mark", func(t *testing.T) {
		cfg, err := load(t, filepath.Join("certs", "ca.pem"), append([]byte(utf8BOM), caPEM...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ca.Verify(x509.VerifyOptions{Roots: cfg.RootCAs()}); err != nil {
			t.Errorf("the bundle's CA is not trusted: %v", err)
		}
	})

	t.Run("UTF-16", func(t *testing.T) {
		_, err := load(t, filepath.Join("certs", "ca.pem"), []byte(utf16(string(caPEM), true)))
		if err == nil || !strings.Contains(err.Error(), "save it as UTF-8") {
			t.Errorf("Load = %v, want an error asking for UTF-8", err)
		}
	})

	if _, err := load(t, "missing.pem", nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: err = %v, want ErrNotExist", err)
	}
	for name, bundle := range map[string][]byte{
		"empty":            {},
		"whitespace":       []byte(" \n\t\r\n"),
		"not PEM":          []byte("not a certificate"),
		"private key":      keyPEM,
		"key after cert":   append(append([]byte{}, caPEM...), keyPEM...),
		"garbage after":    append(append([]byte{}, caPEM...), "trailing"...),
		"garbage before":   append([]byte("Bag Attributes\n"), caPEM...),
		"garbage between":  append(append(append([]byte{}, caPEM...), "junk\n"...), otherPEM...),
		"unparsable cert":  badCertPEM,
		"broken then good": append([]byte("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n"), caPEM...),
	} {
		if _, err := load(t, filepath.Join("certs", "ca.pem"), bundle); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
	for name, body := range map[string]string{
		"empty path": `{"server_url":"https://a.example/mcp","ca_file":""}`,
		"null path":  `{"server_url":"https://a.example/mcp","ca_file":null}`,
		"not string": `{"server_url":"https://a.example/mcp","ca_file":1}`,
	} {
		if _, err := Load(writeFile(t, body)); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestFind(t *testing.T) {
	valid := `{"server_url":"https://a.example/mcp"}`
	write := func(t *testing.T, dir, body string) string {
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("executable directory first", func(t *testing.T) {
		exeDir, home := t.TempDir(), t.TempDir()
		want := write(t, exeDir, valid)
		write(t, home, valid)
		if got, err := find(exeDir, home); got != want || err != nil {
			t.Errorf("find = %q, %v; want %q", got, err, want)
		}
	})

	t.Run("then home", func(t *testing.T) {
		exeDir, home := t.TempDir(), t.TempDir()
		want := write(t, home, valid)
		if got, err := find(exeDir, home); got != want || err != nil {
			t.Errorf("find = %q, %v; want %q", got, err, want)
		}
	})

	t.Run("a broken file does not fall through", func(t *testing.T) {
		exeDir, home := t.TempDir(), t.TempDir()
		broken := write(t, exeDir, `{"server_url":`)
		write(t, home, valid)
		got, err := find(exeDir, home)
		if got != broken || err != nil {
			t.Fatalf("find = %q, %v; want %q", got, err, broken)
		}
		if _, err := Load(got); err == nil {
			t.Error("Load succeeded on a broken file")
		}
	})

	t.Run("a dangling link does not fall through", func(t *testing.T) {
		exeDir, home := t.TempDir(), t.TempDir()
		link := filepath.Join(exeDir, FileName)
		if err := os.Symlink(filepath.Join(exeDir, "missing.json"), link); err != nil {
			t.Skipf("cannot create a symlink: %v", err)
		}
		write(t, home, valid)
		if got, err := find(exeDir, home); got != link || err != nil {
			t.Errorf("find = %q, %v; want %q", got, err, link)
		}
	})

	t.Run("neither exists", func(t *testing.T) {
		exeDir, home := t.TempDir(), t.TempDir()
		_, err := find(exeDir, home)
		if err == nil || !strings.Contains(err.Error(), filepath.Join(exeDir, FileName)) || !strings.Contains(err.Error(), filepath.Join(home, FileName)) {
			t.Errorf("find error = %v, want both searched paths", err)
		}
	})
}

func TestDataDir(t *testing.T) {
	exeDir := t.TempDir()
	want := filepath.Join(exeDir, "mcp-bridge-data", currentUserID(t))
	if dir, err := DataDir(exeDir); dir != want || err != nil {
		t.Fatalf("DataDir = %q, %v; want %q", dir, err, want)
	}
	checkPrivate(t, want)

	loosen(t, want)
	if dir, err := DataDir(exeDir); dir != want || err != nil {
		t.Fatalf("second DataDir = %q, %v; want %q", dir, err, want)
	}
	checkPrivate(t, want)
}

func TestDataDirRefusesLinks(t *testing.T) {
	for kind, plant := range linkKinds {
		t.Run(kind, func(t *testing.T) {
			exeDir, target := t.TempDir(), t.TempDir()
			loosen(t, target)
			link := filepath.Join(exeDir, "mcp-bridge-data", currentUserID(t))
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			plant(t, link, target)
			if dir, err := DataDir(exeDir); err == nil || !strings.Contains(err.Error(), "cannot create data directory "+link) {
				t.Errorf("DataDir = %q, %v; want the data directory error", dir, err)
			}
			checkLoose(t, target)
		})
	}
}

func TestDataDirUnwritable(t *testing.T) {
	exeDir := t.TempDir()
	denyWrite(t, exeDir)
	if dir, err := DataDir(exeDir); err == nil {
		t.Errorf("DataDir = %q, want an error", dir)
	}
}

const utf8BOM = "\xef\xbb\xbf"

// utf16 encodes ASCII the way PowerShell 5 writes a redirected file, with a
// byte order mark.
func utf16(s string, littleEndian bool) string {
	out := []byte{0xFE, 0xFF}
	if littleEndian {
		out = []byte{0xFF, 0xFE}
	}
	for i := range len(s) {
		if littleEndian {
			out = append(out, s[i], 0)
		} else {
			out = append(out, 0, s[i])
		}
	}
	return string(out)
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newCA(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "config test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseHTTPSURLErrorsDoNotQuoteTheURL(t *testing.T) {
	for _, raw := range []string{
		"https://example.com:65536/a?secret=TEST_SECRET",
		"http://example.com/a?secret=TEST_SECRET",
		"https://example.com/a?secret=TEST_SECRET#f",
		"https://exa mple.com/a?secret=TEST_SECRET",
		"https://example.com/a?secret=TEST_SECRET\x7f",
	} {
		if _, err := ParseHTTPSURL(raw); err == nil || strings.Contains(err.Error(), "TEST_SECRET") {
			t.Errorf("ParseHTTPSURL(%q) = %v, want an error without the query", raw, err)
		}
	}
	if _, err := ParseHTTPSURL("https://example.com:8443/a?b=c"); err != nil {
		t.Errorf("a port and a query: %v", err)
	}
}
