package integration

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
)

const internetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func TestWindowsProxySettings(t *testing.T) {
	requireBinary(t)
	settings := openKey(t, internetSettings)
	connections := openKey(t, internetSettings+`\Connections`)
	preserve(t, settings, "ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")
	preserve(t, connections, "DefaultConnectionSettings")

	t.Run("static", func(t *testing.T) {
		proxy := mockmcp.StartProxy(t)
		deleteValues(t, settings, "AutoConfigURL")
		deleteValues(t, connections, "DefaultConnectionSettings")
		check(t, settings.SetDWordValue("ProxyEnable", 1))
		check(t, settings.SetStringValue("ProxyServer", strings.TrimPrefix(proxy.URL, "http://")))
		check(t, settings.SetStringValue("ProxyOverride", "<local>"))
		checkRoutedThrough(t, proxy, "windows-static")
	})

	t.Run("PAC", func(t *testing.T) {
		proxy := mockmcp.StartProxy(t)
		pac := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
			fmt.Fprintf(w, `function FindProxyForURL(u,h){return "PROXY %s";}`, strings.TrimPrefix(proxy.URL, "http://"))
		}))
		t.Cleanup(pac.Close)
		check(t, settings.SetDWordValue("ProxyEnable", 0))
		deleteValues(t, settings, "ProxyServer", "ProxyOverride")
		deleteValues(t, connections, "DefaultConnectionSettings")
		check(t, settings.SetStringValue("AutoConfigURL", pac.URL+"/proxy.pac"))
		checkRoutedThrough(t, proxy, "windows-auto")
	})
}

func checkRoutedThrough(t *testing.T, proxy *mockmcp.Proxy, source string) {
	t.Helper()
	srv := mockmcp.New(t)
	serverURL := onTestHost(t, srv.URL)
	h := startBridge(t, binary(), serverURL)
	h.initialize("2025-06-18")
	if c := within(t, "CONNECT", proxy.Connects); c.Target != hostPort(t, serverURL) {
		t.Errorf("CONNECT %s, want %s", c.Target, hostPort(t, serverURL))
	}
	if log := h.logText(); !strings.Contains(log, "source="+source+" proxy="+proxy.URL) {
		t.Errorf("log does not show the %s route through %s:\n%s", source, proxy.URL, log)
	}
}

func openKey(t *testing.T, path string) registry.Key {
	t.Helper()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("open HKCU\\%s: %v", path, err)
	}
	t.Cleanup(func() { k.Close() })
	return k
}

func preserve(t *testing.T, k registry.Key, names ...string) {
	t.Helper()
	for _, name := range names {
		restore := snapshot(t, k, name)
		t.Cleanup(func() {
			if err := restore(); err != nil {
				t.Errorf("restore %s: %v", name, err)
			}
		})
	}
}

func snapshot(t *testing.T, k registry.Key, name string) (restore func() error) {
	t.Helper()
	_, typ, err := k.GetValue(name, nil)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return func() error { return deleteValue(k, name) }
	case err != nil:
		t.Fatalf("read %s: %v", name, err)
	}
	switch typ {
	case registry.DWORD:
		v, _, err := k.GetIntegerValue(name)
		check(t, err)
		return func() error { return k.SetDWordValue(name, uint32(v)) }
	case registry.SZ:
		v, _, err := k.GetStringValue(name)
		check(t, err)
		return func() error { return k.SetStringValue(name, v) }
	case registry.EXPAND_SZ:
		v, _, err := k.GetStringValue(name)
		check(t, err)
		return func() error { return k.SetExpandStringValue(name, v) }
	case registry.BINARY:
		v, _, err := k.GetBinaryValue(name)
		check(t, err)
		return func() error { return k.SetBinaryValue(name, v) }
	}
	t.Fatalf("%s has unexpected registry type %d", name, typ)
	return nil
}

func deleteValues(t *testing.T, k registry.Key, names ...string) {
	t.Helper()
	for _, name := range names {
		check(t, deleteValue(k, name))
	}
}

func deleteValue(k registry.Key, name string) error {
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
