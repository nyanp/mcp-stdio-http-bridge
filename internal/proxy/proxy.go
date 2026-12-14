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
	"sync"
	"unicode"
)

type Route struct {
	URL    *url.URL // nil means direct
	Source Source
}

// Source is the setting a Route came from.
type Source string

const (
	SourceEnv           Source = "env"
	SourceWindowsStatic Source = "windows-static"
	SourceWindowsAuto   Source = "windows-auto"
	SourceDirect        Source = "direct"
)

// Resolve returns the route to target and logs it with target's host. The log
// shows only the proxy's scheme, host, and port, never its user info.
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
	log.Info("proxy route", "host", target.Host, "source", r.Source, "proxy", proxy)
	return r
}

// PerHost returns a Proxy function for http.Transport. It resolves the route
// to a host when the first request for it arrives, and reuses that route for
// every later request to the host.
func PerHost(log *slog.Logger) func(*http.Request) (*url.URL, error) {
	var mu sync.Mutex
	routes := map[string]func() *url.URL{}
	return func(req *http.Request) (*url.URL, error) {
		mu.Lock()
		route, ok := routes[req.URL.Host]
		if !ok {
			target := &url.URL{Scheme: req.URL.Scheme, Host: req.URL.Host, Path: req.URL.Path}
			route = sync.OnceValue(func() *url.URL { return Resolve(target, log).URL })
			routes[req.URL.Host] = route
		}
		mu.Unlock()
		return route(), nil
	}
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
		return Route{Source: SourceDirect}
	}
	if os.Getenv("HTTPS_PROXY") != "" || os.Getenv("https_proxy") != "" {
		u, err := http.ProxyFromEnvironment(&http.Request{URL: target})
		if err != nil {
			log.Warn("HTTPS_PROXY is not a valid proxy URL; connecting directly")
			return Route{Source: SourceEnv}
		}
		return Route{URL: u, Source: SourceEnv}
	}
	if win == nil {
		return Route{Source: SourceDirect}
	}
	s, err := win.ieSettings()
	if err != nil {
		log.Info("cannot read the Windows proxy settings; connecting directly", "err", err)
		return Route{Source: SourceDirect}
	}
	if s.AutoDetect || s.AutoConfigURL != "" {
		list, err := win.autoProxy(target.String(), s.AutoDetect, s.AutoConfigURL)
		var u *url.URL
		if err == nil {
			u, err = httpsProxy(list)
		}
		if err == nil {
			return Route{URL: u, Source: SourceWindowsAuto}
		}
		log.Info("Windows automatic proxy configuration failed", "auto_detect", s.AutoDetect, "pac", s.AutoConfigURL != "", "err", err)
	}
	switch {
	case s.Proxy == "":
		return Route{Source: SourceDirect}
	case bypassed(s.Bypass, target):
		return Route{Source: SourceWindowsStatic}
	}
	u, err := httpsProxy(s.Proxy)
	if err != nil {
		log.Info("ignoring an invalid Windows proxy setting; connecting directly", "err", err)
		return Route{Source: SourceDirect}
	}
	return Route{URL: u, Source: SourceWindowsStatic}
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
