package proxy

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var systemSettings winHTTP = winHTTPAPI{}

var (
	winhttp              = windows.NewLazySystemDLL("winhttp.dll")
	procGetIEProxyConfig = winhttp.NewProc("WinHttpGetIEProxyConfigForCurrentUser")
	procOpen             = winhttp.NewProc("WinHttpOpen")
	procSetTimeouts      = winhttp.NewProc("WinHttpSetTimeouts")
	procGetProxyForURL   = winhttp.NewProc("WinHttpGetProxyForUrl")
	procCloseHandle      = winhttp.NewProc("WinHttpCloseHandle")
	procGlobalFree       = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const (
	accessTypeNoProxy   = 1
	autoProxyAutoDetect = 0x1
	autoProxyConfigURL  = 0x2
	autoDetectDHCP      = 0x1
	autoDetectDNSA      = 0x2
	timeoutMillis       = 10000
)

type ieProxyConfig struct {
	autoDetect    int32
	autoConfigURL *uint16
	proxy         *uint16
	bypass        *uint16
}

type autoProxyOptions struct {
	flags                 uint32
	autoDetectFlags       uint32
	autoConfigURL         *uint16
	reserved              uintptr
	reserved2             uint32
	autoLogonIfChallenged int32
}

type proxyInfo struct {
	accessType uint32
	proxy      *uint16
	bypass     *uint16
}

type winHTTPAPI struct{}

func (winHTTPAPI) ieSettings() (winSettings, error) {
	if err := winhttp.Load(); err != nil {
		return winSettings{}, err
	}
	var c ieProxyConfig
	if ok, _, err := procGetIEProxyConfig.Call(uintptr(unsafe.Pointer(&c))); ok == 0 {
		return winSettings{}, err
	}
	return winSettings{
		AutoDetect:    c.autoDetect != 0,
		AutoConfigURL: take(c.autoConfigURL),
		Proxy:         take(c.proxy),
		Bypass:        take(c.bypass),
	}, nil
}

func (winHTTPAPI) autoProxy(target string, autoDetect bool, pacURL string) (string, error) {
	agent, err := windows.UTF16PtrFromString("mcp-bridge")
	if err != nil {
		return "", err
	}
	targetW, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return "", err
	}
	opts := autoProxyOptions{autoLogonIfChallenged: 1}
	if autoDetect {
		opts.flags |= autoProxyAutoDetect
		opts.autoDetectFlags = autoDetectDHCP | autoDetectDNSA
	}
	if pacURL != "" {
		opts.flags |= autoProxyConfigURL
		if opts.autoConfigURL, err = windows.UTF16PtrFromString(pacURL); err != nil {
			return "", err
		}
	}
	session, _, err := procOpen.Call(uintptr(unsafe.Pointer(agent)), accessTypeNoProxy, 0, 0, 0)
	if session == 0 {
		return "", err
	}
	defer procCloseHandle.Call(session)
	procSetTimeouts.Call(session, timeoutMillis, timeoutMillis, timeoutMillis, timeoutMillis)
	var info proxyInfo
	if ok, _, err := procGetProxyForURL.Call(session, uintptr(unsafe.Pointer(targetW)), uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&info))); ok == 0 {
		return "", err
	}
	proxy := take(info.proxy)
	take(info.bypass)
	if info.accessType == accessTypeNoProxy {
		return "", nil
	}
	return proxy, nil
}

func take(p *uint16) string {
	if p == nil {
		return ""
	}
	defer procGlobalFree.Call(uintptr(unsafe.Pointer(p)))
	return windows.UTF16PtrToString(p)
}
