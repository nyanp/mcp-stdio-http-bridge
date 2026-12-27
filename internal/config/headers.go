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

// envRef matches the only placeholder a header value may use. mcp-remote
// accepts the same syntax.
var envRef = regexp.MustCompile(`\$\{([^}]*)\}`)

// refusedHeaders are the headers the bridge or the transport sets itself,
// plus the hop-by-hop headers of RFC 9110 7.6.1, in canonical form. A
// configured value for one of them would be overwritten or would break the
// transport: Accept-Encoding, for example, turns off the transparent gzip
// that keeps a response body decodable.
var refusedHeaders = []string{
	"Accept", "Accept-Encoding", "Connection", "Content-Length", "Content-Type",
	"Host", "Keep-Alive", "Last-Event-Id", "Mcp-Protocol-Version", "Mcp-Session-Id",
	"Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// parseHeaders validates the headers object and expands ${NAME} in each value
// from the environment. Names keep the spelling the config used, for a server
// that matches a header name case-sensitively. Its errors never quote a
// value, because a header value is a credential more often than not; the
// names are safe, and the log repeats them at debug level.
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
	// Sorted, so a config with two problems always reports the same one.
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !validHeaderName(name) {
			return nil, fmt.Errorf("%q is not a valid header name", name)
		}
		canonical := http.CanonicalHeaderKey(name)
		if first, dup := byCanonical[canonical]; dup {
			return nil, fmt.Errorf("%q and %q are the same header", first, name)
		}
		byCanonical[canonical] = name
		if slices.Contains(refusedHeaders, canonical) {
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
		headers[name] = value
	}
	return headers, nil
}

// expandEnv replaces every ${NAME} with the environment variable NAME. An
// unset variable is an error, unlike in mcp-remote, which leaves the
// placeholder in the value and sends it as the credential.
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
			// Refused for the same reason as an unset one: an empty value
			// here means an empty credential on the wire.
			bad = fmt.Errorf("environment variable %s is empty", name)
		}
		return env
	})
	return expanded, bad
}

// tokenPunctuation is the punctuation an RFC 9110 token may contain.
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

// validHeaderValue accepts what net/http sends, except that it also refuses
// an empty value and one that begins or ends with a space or a tab. Trimming
// whitespace away silently, or sending an empty credential, would hide a typo
// in the config or in the environment it reads.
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
