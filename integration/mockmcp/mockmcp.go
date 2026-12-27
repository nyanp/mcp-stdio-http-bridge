// Package mockmcp is a scripted MCP server for tests. It speaks Streamable
// HTTP, or the legacy HTTP+SSE transport of protocol 2024-11-05. Each test
// registers a handler per JSON-RPC method, and the server reports every
// message it receives on channels so tests synchronize without sleeping.
package mockmcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// SessionID is the session ID the default initialize handler assigns.
const SessionID = "session-1"

// LegacyEndpoint is the endpoint event a legacy server sends by default.
const LegacyEndpoint = "/mcp/messages?sessionId=" + SessionID

// StickyCookie is the cookie a legacy server plants and requires, as a load
// balancer that pins sessions does. See RequireCookie.
func StickyCookie() *http.Cookie { return &http.Cookie{Name: "lb", Value: "node-1", Path: "/"} }

// Header is the MCP state of one HTTP request the server received.
type Header struct {
	Method          string
	SessionID       string
	ProtocolVersion string
}

// TLSServer is an HTTPS server whose certificate comes from the test CA.
type TLSServer struct {
	URL    string
	Origin string
}

// Leaf selects the certificate a test server presents.
type Leaf int

const (
	// Trusted is a valid certificate from the test CA.
	Trusted Leaf = iota
	// UntrustedCA is a valid certificate from a CA that nothing trusts.
	UntrustedCA
	// WrongHost is a certificate from the test CA for another host name.
	WrongHost
	// Expired is a certificate from the test CA that expired an hour ago.
	Expired
)

// CertSpec is a certificate to serve, for the cases Leaf does not cover. A
// spec with no DNSNames and no IPAddresses has no subject alternative name at
// all, so a client can only match it by its common name.
type CertSpec struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []string
	// UntrustedCA signs with a throwaway CA instead of the test CA.
	UntrustedCA bool
}

// TLSOptions configure StartTLS. The zero value serves a trusted certificate
// over TLS 1.2 or later.
type TLSOptions struct {
	Leaf Leaf
	// Cert serves this certificate instead of the one Leaf selects.
	Cert *CertSpec
	// MaxVersion caps the TLS version, and lowers the minimum to the cap, so
	// tls.VersionTLS10 makes a TLS 1.0-only server.
	MaxVersion uint16
}

// StartTLS serves h over HTTPS at path /mcp with a fresh certificate, and
// stops the server when the test ends.
func StartTLS(t testing.TB, h http.Handler, opts TLSOptions) *TLSServer {
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{opts.certificate()}}
	if opts.MaxVersion != 0 {
		srv.TLS.MaxVersion = opts.MaxVersion
		srv.TLS.MinVersion = min(srv.TLS.MinVersion, opts.MaxVersion)
	}
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return &TLSServer{URL: srv.URL + "/mcp", Origin: srv.URL}
}

func (o TLSOptions) certificate() tls.Certificate {
	valid := time.Now().Add(time.Hour)
	names := []string{"127.0.0.1", "::1", "localhost", TestHost}
	switch {
	case o.Cert != nil:
		ca := testCA()
		if o.Cert.UntrustedCA {
			ca = newAuthority()
		}
		return ca.issue(valid, *o.Cert)
	case o.Leaf == UntrustedCA:
		return newAuthority().issue(valid, forNames(names...))
	case o.Leaf == WrongHost:
		return testCA().issue(valid, forNames("wrong.test"))
	case o.Leaf == Expired:
		return testCA().issue(time.Now().Add(-time.Hour), forNames(names...))
	}
	return testCA().issue(valid, forNames(names...))
}

// forNames is the spec Leaf selects: the first name is the common name, and
// every name is a subject alternative name too.
func forNames(names ...string) CertSpec {
	spec := CertSpec{CommonName: names[0]}
	for _, name := range names {
		if net.ParseIP(name) != nil {
			spec.IPAddresses = append(spec.IPAddresses, name)
		} else {
			spec.DNSNames = append(spec.DNSNames, name)
		}
	}
	return spec
}

// Server is a running scripted mock. Create it with New.
type Server struct {
	*TLSServer

	// Received gets every JSON-RPC message the server receives by POST.
	Received chan jsonrpc.Message
	// Streams gets each standalone GET stream, or each legacy event stream,
	// when it opens.
	Streams chan *Stream
	// Deleted gets the session ID of each DELETE.
	Deleted chan string

	done chan struct{}

	mu         sync.Mutex
	front      http.Handler
	handlers   map[string]Handler
	headers    []Header
	expired    bool
	getStatus  int
	legacy     bool
	endpoint   string
	postStatus int
	session    *Stream
	cookie     *http.Cookie
	planted    bool
}

type Handler func(*Exchange)

// New starts a TLS server with a certificate from the test CA. Its default
// initialize handler returns InitializeResult(version) for the client's
// version and assigns SessionID. Unknown methods get JSON-RPC error -32601.
func New(t testing.TB) *Server {
	return start(t, false, TLSOptions{})
}

// NewWithTLS is New with a chosen server certificate.
func NewWithTLS(t testing.TB, opts TLSOptions) *Server {
	return start(t, false, opts)
}

// NewLegacy starts a server that speaks only the HTTP+SSE transport of
// protocol 2024-11-05 at the same URL. A GET opens the event stream, which
// first sends LegacyEndpoint, and replies to POSTs arrive on that stream.
// A POST to the URL itself gets 405. The default initialize handler answers
// protocol version 2024-11-05 whatever the client asks for. The server
// requires StickyCookie, as a load balancer in front of it would.
func NewLegacy(t testing.TB) *Server {
	s := start(t, true, TLSOptions{})
	s.Handle("initialize", func(e *Exchange) { e.Reply(InitializeResult("2024-11-05")) })
	s.RequireCookie(StickyCookie())
	return s
}

func start(t testing.TB, legacy bool, tlsOpts TLSOptions) *Server {
	s := &Server{
		legacy:     legacy,
		endpoint:   LegacyEndpoint,
		postStatus: http.StatusMethodNotAllowed,
		Received:   make(chan jsonrpc.Message, 256),
		Streams:    make(chan *Stream, 8),
		Deleted:    make(chan string, 8),
		done:       make(chan struct{}),
		handlers:   map[string]Handler{},
	}
	s.Handle("initialize", func(e *Exchange) {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(e.Request.Params, &p)
		e.SetHeader("Mcp-Session-Id", SessionID)
		e.Reply(InitializeResult(p.ProtocolVersion))
	})
	s.Handle("ping", func(e *Exchange) { e.Reply(map[string]any{}) })
	s.front = http.HandlerFunc(s.serveMCP)

	s.TLSServer = StartTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		front := s.front
		s.mu.Unlock()
		front.ServeHTTP(w, r)
	}), tlsOpts)
	t.Cleanup(func() { close(s.done) })
	return s
}

func InitializeResult(protocolVersion string) map[string]any {
	return map[string]any{
		"protocolVersion": protocolVersion,
		"serverInfo":      map[string]any{"name": "mockmcp", "version": "1.2.3", "title": "Mock MCP"},
		"instructions":    "mock instructions",
		"capabilities": map[string]any{
			"tools":        map[string]any{"listChanged": true},
			"resources":    map[string]any{"subscribe": true, "listChanged": true},
			"prompts":      map[string]any{},
			"logging":      map[string]any{},
			"completions":  map[string]any{},
			"experimental": map[string]any{"example.com/feature": map[string]any{"level": 2}},
		},
	}
}

// Wrap puts mw in front of the MCP endpoint, for example an authorization
// layer. Requests that mw answers itself are not recorded.
func (s *Server) Wrap(mw func(http.Handler) http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.front = mw(http.HandlerFunc(s.serveMCP))
}

func (s *Server) Handle(method string, h Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[method] = h
}

// Expire makes the server answer 404 to every request that carries a
// session ID, as a server does after its session ends. A legacy server
// answers 404 to every POST to its endpoint.
func (s *Server) Expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expired = true
}

// SetGETStatus makes the server answer standalone GET requests with status
// instead of opening a stream.
func (s *Server) SetGETStatus(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getStatus = status
}

// SetEndpoint makes a legacy server send data in its endpoint event. Empty
// data sends no endpoint event.
func (s *Server) SetEndpoint(data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endpoint = data
}

// RequireCookie makes the server set c on the first response it sends and
// answer 400 to every request after that which does not carry it, as a load
// balancer that pins a session to one node does.
func (s *Server) RequireCookie(c *http.Cookie) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cookie = c
}

// SetPOSTStatus makes a legacy server answer a POST to its URL with status.
func (s *Server) SetPOSTStatus(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.postStatus = status
}

func (s *Server) Headers() []Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Header(nil), s.headers...)
}

// Done is closed when the test ends. Handlers that block must also select
// on it.
func (s *Server) Done() <-chan struct{} { return s.done }

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.headers = append(s.headers, Header{
		Method:          r.Method,
		SessionID:       r.Header.Get("Mcp-Session-Id"),
		ProtocolVersion: r.Header.Get("Mcp-Protocol-Version"),
	})
	expired := s.expired && r.Header.Get("Mcp-Session-Id") != ""
	getStatus := s.getStatus
	legacy := s.legacy
	s.mu.Unlock()

	if !s.cookieOK(w, r) {
		return
	}
	if legacy {
		s.serveLegacy(w, r, getStatus)
		return
	}
	if expired {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.servePOST(w, r)
	case http.MethodGet:
		if getStatus != 0 {
			http.Error(w, http.StatusText(getStatus), getStatus)
			return
		}
		st := openStream(w, r)
		s.Streams <- st
		st.serve(s.done)
	case http.MethodDelete:
		s.Deleted <- r.Header.Get("Mcp-Session-Id")
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// cookieOK plants the required cookie on the first response and reports
// whether r, if it came after that one, carried the cookie back.
func (s *Server) cookieOK(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	c, planted := s.cookie, s.planted
	if c != nil {
		s.planted = true
	}
	s.mu.Unlock()
	switch {
	case c == nil:
		return true
	case !planted:
		http.SetCookie(w, c)
		return true
	}
	if got, err := r.Cookie(c.Name); err != nil || got.Value != c.Value {
		http.Error(w, "no session cookie", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) servePOST(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	msg, err := jsonrpc.DecodeMessage(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.Received <- msg
	req, ok := msg.(*jsonrpc.Request)
	if !ok || !req.IsCall() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	s.dispatch(&Exchange{Request: req, w: w, r: r, ctx: r.Context(), server: s})
}

func (s *Server) dispatch(e *Exchange) {
	s.mu.Lock()
	h, ok := s.handlers[e.Request.Method]
	s.mu.Unlock()
	if !ok {
		e.Fail(jsonrpc.CodeMethodNotFound, "method not found: "+e.Request.Method)
		return
	}
	h(e)
}

func (s *Server) serveLegacy(w http.ResponseWriter, r *http.Request, getStatus int) {
	s.mu.Lock()
	endpoint, postStatus, expired, session := s.endpoint, s.postStatus, s.expired, s.session
	s.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/mcp":
		if getStatus != 0 {
			http.Error(w, http.StatusText(getStatus), getStatus)
			return
		}
		st := openStream(w, r)
		s.mu.Lock()
		s.session = st
		s.mu.Unlock()
		if endpoint != "" {
			st.SendRaw("event: endpoint\ndata: " + endpoint + "\n\n")
		}
		s.Streams <- st
		st.serve(s.done)
	case r.Method == http.MethodPost && r.URL.Path == "/mcp":
		http.Error(w, http.StatusText(postStatus), postStatus)
	case r.Method == http.MethodPost && r.URL.Path == "/mcp/messages":
		if expired || session == nil || r.URL.Query().Get("sessionId") != SessionID {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		msg, err := jsonrpc.DecodeMessage(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.Received <- msg
		req, ok := msg.(*jsonrpc.Request)
		if !ok || !req.IsCall() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		e := &Exchange{Request: req, w: w, r: r, ctx: session.ctx, server: s, legacy: session}
		s.dispatch(e)
		e.accept()
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// Exchange is one JSON-RPC call and its HTTP response. On a legacy server,
// replies go to the event stream, and the POST gets 202 Accepted when the
// first reply is sent or the handler returns.
type Exchange struct {
	Request *jsonrpc.Request
	w       http.ResponseWriter
	r       *http.Request
	ctx     context.Context
	server  *Server
	legacy  *Stream
	wrote   bool
}

// Context ends when the client disconnects. On a legacy server it ends when
// the event stream closes.
func (e *Exchange) Context() context.Context { return e.ctx }

func (e *Exchange) accept() {
	if !e.wrote {
		e.wrote = true
		e.w.WriteHeader(http.StatusAccepted)
		e.w.(http.Flusher).Flush()
	}
}

// SetHeader sets a response header. Call it before any reply.
func (e *Exchange) SetHeader(key, value string) { e.w.Header().Set(key, value) }

// Reply sends result as an application/json response.
func (e *Exchange) Reply(result any) {
	e.writeJSON(http.StatusOK, response(e.Request.ID, result, nil))
}

// Fail sends a JSON-RPC error as an application/json response.
func (e *Exchange) Fail(code int64, message string) {
	e.writeJSON(http.StatusOK, response(e.Request.ID, nil, &jsonrpc.Error{Code: code, Message: message}))
}

func (e *Exchange) HTTPError(status int, contentType, body string) {
	e.wrote = true
	e.w.Header().Set("Content-Type", contentType)
	e.w.WriteHeader(status)
	io.WriteString(e.w, body)
}

// Stream switches the response to SSE. On a legacy server it returns the
// event stream.
func (e *Exchange) Stream() *Stream {
	if e.legacy != nil {
		e.accept()
		return e.legacy
	}
	e.wrote = true
	return openStream(e.w, e.r)
}

// Wait blocks until ch is ready, the client disconnects, or the test ends.
// It reports whether ch was ready.
func (e *Exchange) Wait(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-e.ctx.Done():
	case <-e.server.done:
	}
	return false
}

func (e *Exchange) ReplyOn(st *Stream, result any) {
	st.Send(response(e.Request.ID, result, nil))
}

func (e *Exchange) writeJSON(status int, msg jsonrpc.Message) {
	if e.legacy != nil {
		e.accept()
		e.legacy.Send(msg)
		return
	}
	e.wrote = true
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		panic(err)
	}
	e.w.Header().Set("Content-Type", "application/json")
	e.w.WriteHeader(status)
	e.w.Write(data)
}

// Stream is an SSE response.
type Stream struct {
	ctx      context.Context
	drop     chan struct{}
	dropOnce sync.Once

	mu       sync.Mutex
	w        http.ResponseWriter
	finished bool
}

func openStream(w http.ResponseWriter, r *http.Request) *Stream {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	return &Stream{ctx: r.Context(), drop: make(chan struct{}), w: w}
}

// serve marks the stream finished before the handler returns, because
// net/http forbids writes to a ResponseWriter after that.
func (st *Stream) serve(done <-chan struct{}) {
	select {
	case <-st.ctx.Done():
	case <-done:
	case <-st.drop:
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.finished = true
}

// Drop ends a GET stream from the server side.
func (st *Stream) Drop() { st.dropOnce.Do(func() { close(st.drop) }) }

// Send writes msg as one SSE message event.
func (st *Stream) Send(msg jsonrpc.Message) {
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		panic(err)
	}
	st.SendRaw("event: message\ndata: " + string(data) + "\n\n")
}

func (st *Stream) SendRaw(raw string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.finished {
		return
	}
	io.WriteString(st.w, raw)
	st.w.(http.Flusher).Flush()
}

func Request(id any, method string, params any) *jsonrpc.Request {
	return &jsonrpc.Request{ID: mustID(id), Method: method, Params: mustJSON(params)}
}

func Notification(method string, params any) *jsonrpc.Request {
	return &jsonrpc.Request{Method: method, Params: mustJSON(params)}
}

func response(id jsonrpc.ID, result any, rpcErr *jsonrpc.Error) *jsonrpc.Response {
	res := &jsonrpc.Response{ID: id}
	if rpcErr != nil {
		res.Error = rpcErr
	} else {
		res.Result = mustJSON(result)
	}
	return res
}

func mustID(v any) jsonrpc.ID {
	if n, ok := v.(int); ok {
		v = float64(n)
	}
	id, err := jsonrpc.MakeID(v)
	if err != nil {
		panic(err)
	}
	return id
}

func mustJSON(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// TestHost is a name in the reserved .test domain. Server certificates are
// valid for it, and it resolves nowhere, so a request to it succeeds only
// through a proxy that routes it to 127.0.0.1.
const TestHost = "mcp.test"

// CAPEM returns the PEM certificate of the test CA. Each test process has one
// test CA with a random serial number.
func CAPEM() []byte { return testCA().pem }

var testCA = sync.OnceValue(newAuthority)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthority() *authority {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "mcp-bridge test CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key))
	return &authority{
		cert: must(x509.ParseCertificate(der)),
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (a *authority) issue(notAfter time.Time, spec CertSpec) tls.Certificate {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: spec.CommonName},
		NotBefore:    notAfter.Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     spec.DNSNames,
	}
	for _, name := range spec.IPAddresses {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(name))
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func randomSerial() *big.Int {
	return must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func (h Header) String() string {
	return fmt.Sprintf("%s session=%q version=%q", h.Method, h.SessionID, h.ProtocolVersion)
}
