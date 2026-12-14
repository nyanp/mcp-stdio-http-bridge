package mockmcp

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Proxy is an HTTP CONNECT proxy for tests. It tunnels to the same port on
// 127.0.0.1 for TestHost and refuses every other host, so tests never reach
// the network.
type Proxy struct {
	// URL is the proxy's http URL.
	URL string
	// Connects gets every CONNECT request the proxy receives, before it
	// answers.
	Connects chan Connect

	done chan struct{}

	mu      sync.Mutex
	status  int
	raw     func(*http.Request) string
	held    chan struct{}
	closed  bool
	conns   []net.Conn
	tunnels sync.WaitGroup
}

// Connect is one CONNECT request.
type Connect struct {
	Target        string
	Authorization string
}

// StartProxy starts a proxy and stops it when the test ends.
func StartProxy(t testing.TB) *Proxy {
	p := &Proxy{Connects: make(chan Connect, 64), done: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(p.serveHTTP))
	p.URL = srv.URL
	t.Cleanup(func() {
		close(p.done)
		srv.Close()
		p.mu.Lock()
		p.closed = true
		for _, c := range p.conns {
			c.Close()
		}
		p.mu.Unlock()
		p.tunnels.Wait()
	})
	return p
}

// SetStatus makes the proxy answer every CONNECT with status instead of
// opening a tunnel. A 407 asks for Basic credentials.
func (p *Proxy) SetStatus(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status = status
}

// Hold makes the proxy wait to answer each CONNECT until release is called
// or the test ends.
func (p *Proxy) Hold() (release func()) {
	held := make(chan struct{})
	p.mu.Lock()
	defer p.mu.Unlock()
	p.held = held
	return sync.OnceFunc(func() { close(held) })
}

// SetRawReply makes the proxy answer every CONNECT by writing reply(r) to
// the connection and closing it. An empty reply closes the connection
// without an answer.
func (p *Proxy) SetRawReply(reply func(r *http.Request) string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.raw = reply
}

func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	p.Connects <- Connect{Target: r.Host, Authorization: r.Header.Get("Proxy-Authorization")}
	p.mu.Lock()
	status, raw, held := p.status, p.raw, p.held
	p.mu.Unlock()
	if held != nil {
		select {
		case <-held:
		case <-p.done:
		}
	}
	host, port, _ := net.SplitHostPort(r.Host)
	switch {
	case raw != nil:
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		io.WriteString(conn, raw(r))
		conn.Close()
		return
	case status == http.StatusProxyAuthRequired:
		w.Header().Set("Proxy-Authenticate", `Basic realm="mockmcp"`)
		http.Error(w, http.StatusText(status), status)
		return
	case status != 0:
		http.Error(w, http.StatusText(status), status)
		return
	case host != TestHost:
		http.Error(w, "unknown host", http.StatusBadGateway)
		return
	}
	upstream, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	client, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		upstream.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		client.Close()
		upstream.Close()
		return
	}
	p.conns = append(p.conns, client, upstream)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	p.tunnels.Add(2)
	go p.pipe(upstream, buf.Reader, client)
	go p.pipe(client, upstream, upstream)
}

func (p *Proxy) pipe(dst net.Conn, src io.Reader, srcConn net.Conn) {
	defer p.tunnels.Done()
	io.Copy(dst, src)
	dst.Close()
	srcConn.Close()
}
