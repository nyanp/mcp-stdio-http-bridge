// Package proxy decides how the bridge reaches its server: through the proxy
// in the environment, through the Windows proxy settings, or directly.
package proxy

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"
)

// Route is how the bridge reaches the server.
type Route struct {
	URL    *url.URL // nil means direct
	Source string   // "env", "windows-static", "windows-auto", "direct"
}

const (
	sourceEnv           = "env"
	sourceWindowsStatic = "windows-static"
	sourceWindowsAuto   = "windows-auto"
	sourceDirect        = "direct"
)

// Resolve returns the route to target and logs it. The log shows only the
// proxy's scheme, host, and port, never its user info.
//
// Loopback addresses are always direct. For any other target, when
// HTTPS_PROXY or https_proxy is set, Go's environment rules decide,
// including NO_PROXY. HTTP_PROXY never applies, because the bridge makes
// only https requests. Otherwise, on Windows, the user's proxy settings
// decide: automatic configuration (WPAD or a PAC file) first, then the
// static proxy and its bypass list.
func Resolve(target *url.URL, log *slog.Logger) Route {
	r := resolve(target, log, systemSettings)
	proxy := "direct"
	if r.URL != nil {
		proxy = (&url.URL{Scheme: r.URL.Scheme, Host: r.URL.Host}).String()
	}
	log.Info("proxy route", "source", r.Source, "proxy", proxy)
	return r
}

type winSettings struct {
	AutoDetect    bool
	AutoConfigURL string
	Proxy         string
	Bypass        string
}

type winHTTP interface {
	ieSettings() (winSettings, error)
	autoProxy(target string, autoDetect bool, pacURL string) (string, error)
}

func resolve(target *url.URL, log *slog.Logger, win winHTTP) Route {
	if isLoopback(target.Hostname()) {
		return Route{Source: sourceDirect}
	}
	if os.Getenv("HTTPS_PROXY") != "" || os.Getenv("https_proxy") != "" {
		u, err := http.ProxyFromEnvironment(&http.Request{URL: target})
		if err != nil {
			log.Warn("HTTPS_PROXY is not a valid proxy URL; connecting directly")
			return Route{Source: sourceEnv}
		}
		return Route{URL: u, Source: sourceEnv}
	}
	if win == nil {
		return Route{Source: sourceDirect}
	}
	s, err := win.ieSettings()
	if err != nil {
		log.Info("cannot read the Windows proxy settings; connecting directly", "err", err)
		return Route{Source: sourceDirect}
	}
	if s.AutoDetect || s.AutoConfigURL != "" {
		list, err := win.autoProxy(target.String(), s.AutoDetect, s.AutoConfigURL)
		if err == nil {
			return fromList(list, sourceWindowsAuto, log)
		}
		log.Info("Windows automatic proxy configuration failed", "auto_detect", s.AutoDetect, "pac", s.AutoConfigURL != "", "err", err)
	}
	switch {
	case s.Proxy == "":
		return Route{Source: sourceDirect}
	case bypassed(s.Bypass, target):
		return Route{Source: sourceWindowsStatic}
	}
	return fromList(s.Proxy, sourceWindowsStatic, log)
}

func fromList(list, source string, log *slog.Logger) Route {
	u, err := httpsProxy(list)
	if err != nil {
		log.Info("ignoring an invalid Windows proxy setting; connecting directly", "source", source, "err", err)
		return Route{Source: sourceDirect}
	}
	return Route{URL: u, Source: source}
}

var errInvalidProxy = errors.New("invalid proxy address")

func httpsProxy(list string) (*url.URL, error) {
	entries := strings.FieldsFunc(list, func(r rune) bool { return r == ';' || unicode.IsSpace(r) })
	var entry string
	if slices.ContainsFunc(entries, func(e string) bool { return strings.Contains(e, "=") }) {
		for _, e := range entries {
			if scheme, addr, _ := strings.Cut(e, "="); strings.EqualFold(scheme, "https") {
				entry = addr
				break
			}
		}
	} else if len(entries) > 0 {
		entry = entries[0]
	}
	if entry == "" || strings.EqualFold(entry, "DIRECT") {
		return nil, nil
	}
	if !strings.Contains(entry, "://") {
		entry = "http://" + entry
	}
	u, err := url.Parse(entry)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errInvalidProxy
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return &url.URL{Scheme: u.Scheme, Host: net.JoinHostPort(u.Hostname(), port)}, nil
}

func bypassed(list string, target *url.URL) bool {
	host, port := strings.ToLower(target.Hostname()), target.Port()
	if port == "" {
		port = "443"
	}
	for _, entry := range strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ';' || r == ',' || unicode.IsSpace(r) }) {
		if entry == "<local>" {
			if !strings.Contains(host, ".") && net.ParseIP(host) == nil {
				return true
			}
			continue
		}
		if scheme, rest, ok := strings.Cut(entry, "://"); ok {
			if scheme != "https" {
				continue
			}
			entry = rest
		}
		pattern, entryPort := strings.Trim(entry, "[]"), ""
		if h, p, err := net.SplitHostPort(entry); err == nil {
			pattern, entryPort = h, p
		}
		if entryPort != "" && entryPort != port {
			continue
		}
		if ok, _ := path.Match(pattern, host); ok {
			return true
		}
	}
	return false
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
