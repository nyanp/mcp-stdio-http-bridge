package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

var envRef = regexp.MustCompile(`\$\{([^}]*)\}`)

// refusedHeaders are the headers the bridge or the transport sets itself,
// plus the hop-by-hop headers of RFC 9110 7.6.1, in canonical form. A
// configured value for one of them would be overwritten or would break the
// transport: Accept-Encoding, for example, turns off the transparent gzip
// that keeps a response body decodable.
var refusedHeaders = []string{
	"Accept", "Accept-Encoding", "Connection", "Content-Length", "Content-Type",
	"Host", "Keep-Alive", "Last-Event-Id", "Mcp-Protocol-Version", "Mcp-Session-Id",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func parseHeaders(raw json.RawMessage) (map[string]string, error) {
	fields, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, nil
	}
	headers := make(map[string]string, len(fields))
	byCanonical := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !validHeaderName(name) {
			return nil, fmt.Errorf("%q is not a valid header name", name)
		}
		canonical := http.CanonicalHeaderKey(name)
		if first, dup := byCanonical[canonical]; dup {
			return nil, fmt.Errorf("%q and %q are the same header", first, name)
		}
		byCanonical[canonical] = name
		if slices.Contains(refusedHeaders, canonical) || strings.HasPrefix(canonical, "Proxy-") {
			return nil, fmt.Errorf("%q is set by the bridge and cannot be configured", name)
		}
		var text *string
		if err := json.Unmarshal(fields[name], &text); err != nil || text == nil {
			return nil, fmt.Errorf("%q must have a string value", name)
		}
		value, err := expandEnv(*text)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		if err := validHeaderValue(value); err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		headers[canonical] = value
	}
	return headers, nil
}

func expandEnv(value string) (string, error) {
	var bad error
	expanded := envRef.ReplaceAllStringFunc(value, func(ref string) string {
		name := ref[len("${") : len(ref)-len("}")]
		env, ok := os.LookupEnv(name)
		switch {
		case name == "":
			bad = errors.New("${} names no environment variable")
		case !ok:
			bad = fmt.Errorf("environment variable %s is not set", name)
		case env == "":
			bad = fmt.Errorf("environment variable %s is empty", name)
		}
		return env
	})
	return expanded, bad
}

const tokenPunctuation = "!#$%&'*+-.^_`|~"

// validHeaderName reports whether name is an RFC 9110 token.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		b := name[i]
		alphanumeric := '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
		if !alphanumeric && !strings.ContainsRune(tokenPunctuation, rune(b)) {
			return false
		}
	}
	return true
}

func validHeaderValue(value string) error {
	if value == "" {
		return errors.New("value is empty")
	}
	for i := range len(value) {
		if b := value[i]; b < ' ' && b != '\t' || b == 0x7f {
			return fmt.Errorf("value contains a control character at byte %d", i)
		}
	}
	if strings.Trim(value, " \t") != value {
		return errors.New("value begins or ends with a space or a tab")
	}
	return nil
}
