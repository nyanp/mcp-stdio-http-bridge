// Package mockmcp is a scripted Streamable HTTP MCP server for tests. Each
// test registers a handler per JSON-RPC method, and the server reports every
// message it receives on channels so tests synchronize without sleeping.
package mockmcp

import (
	"bytes"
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

// Header is the MCP state of one HTTP request the server received.
type Header struct {
	Method          string
	SessionID       string
	ProtocolVersion string
}

// TLSServer is an HTTPS server whose certificate comes from a test CA.
type TLSServer struct {
	URL     string
	CAPEM   []byte
	RootCAs *x509.CertPool
}

// StartTLS serves h over HTTPS at path /mcp with a certificate from a new
// test CA, and stops the server when the test ends.
func StartTLS(t testing.TB, h http.Handler) *TLSServer {
	tlsConfig, caPEM := newTLS(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return &TLSServer{URL: srv.URL + "/mcp", CAPEM: caPEM, RootCAs: pool}
}

// Server is a running scripted mock. Create it with New.
type Server struct {
	*TLSServer

	// Received gets every JSON-RPC message the server receives by POST.
	Received chan jsonrpc.Message
	// Streams gets each standalone GET stream when it opens.
	Streams chan *Stream
	// Deleted gets the session ID of each DELETE.
	Deleted chan string

	done chan struct{}

	mu        sync.Mutex
	handlers  map[string]Handler
	headers   []Header
	expired   bool
	getStatus int
}

type Handler func(*Exchange)

// New starts a TLS server with a certificate from a fresh test CA. Its
// default initialize handler returns InitializeResult(version) for the
// client's version and assigns SessionID. Unknown methods get JSON-RPC error
// -32601.
func New(t testing.TB) *Server {
	s := &Server{
		Received: make(chan jsonrpc.Message, 256),
		Streams:  make(chan *Stream, 8),
		Deleted:  make(chan string, 8),
		done:     make(chan struct{}),
		handlers: map[string]Handler{},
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

	s.TLSServer = StartTLS(t, http.HandlerFunc(s.serveHTTP))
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

func (s *Server) Handle(method string, h Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[method] = h
}

// Expire makes the server answer 404 to every request that carries a
// session ID, as a server does after its session ends.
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

func (s *Server) Headers() []Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Header(nil), s.headers...)
}

// Done is closed when the test ends. Handlers that block must also select
// on it.
func (s *Server) Done() <-chan struct{} { return s.done }

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.headers = append(s.headers, Header{
		Method:          r.Method,
		SessionID:       r.Header.Get("Mcp-Session-Id"),
		ProtocolVersion: r.Header.Get("Mcp-Protocol-Version"),
	})
	expired := s.expired && r.Header.Get("Mcp-Session-Id") != ""
	getStatus := s.getStatus
	s.mu.Unlock()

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
		st := openStream(w)
		s.Streams <- st
		select {
		case <-r.Context().Done():
		case <-s.done:
		}
		st.finish()
	case http.MethodDelete:
		s.Deleted <- r.Header.Get("Mcp-Session-Id")
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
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
	s.mu.Lock()
	h, ok := s.handlers[req.Method]
	s.mu.Unlock()
	e := &Exchange{Request: req, w: w, r: r, server: s}
	if !ok {
		e.Fail(jsonrpc.CodeMethodNotFound, "method not found: "+req.Method)
		return
	}
	h(e)
}

// Exchange is one JSON-RPC call and its HTTP response.
type Exchange struct {
	Request *jsonrpc.Request
	w       http.ResponseWriter
	r       *http.Request
	server  *Server
}

// Context ends when the client disconnects.
func (e *Exchange) Context() context.Context { return e.r.Context() }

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
	e.w.Header().Set("Content-Type", contentType)
	e.w.WriteHeader(status)
	io.WriteString(e.w, body)
}

// Stream switches the response to SSE.
func (e *Exchange) Stream() *Stream { return openStream(e.w) }

// Wait blocks until ch is ready, the client disconnects, or the test ends.
// It reports whether ch was ready.
func (e *Exchange) Wait(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-e.r.Context().Done():
	case <-e.server.done:
	}
	return false
}

func (e *Exchange) ReplyOn(st *Stream, result any) {
	st.Send(response(e.Request.ID, result, nil))
}

func (e *Exchange) writeJSON(status int, msg jsonrpc.Message) {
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
	mu       sync.Mutex
	w        http.ResponseWriter
	finished bool
}

// finish stops writes, so none races with the end of the handler.
func (st *Stream) finish() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.finished = true
}

func openStream(w http.ResponseWriter) *Stream {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	return &Stream{w: w}
}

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

func newTLS(t testing.TB) (*tls.Config, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mcp-bridge test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	var caPEM bytes.Buffer
	pem.Encode(&caPEM, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return cfg, caPEM.Bytes()
}

func (h Header) String() string {
	return fmt.Sprintf("%s session=%q version=%q", h.Method, h.SessionID, h.ProtocolVersion)
}
