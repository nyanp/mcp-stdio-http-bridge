package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"go.uber.org/goleak"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
)

const (
	hangTimeout       = 10 * time.Second
	systemSettingsEnv = "MCP_BRIDGE_TEST_SYSTEM_SETTINGS"
)

var bridgeBin, caFile string

func TestMain(m *testing.M) {
	code := func() int {
		dir, err := os.MkdirTemp("", "mcp-bridge-test")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		bridgeBin = filepath.Join(dir, "mcp-bridge")
		if runtime.GOOS == "windows" {
			bridgeBin += ".exe"
		}
		build := exec.Command("go", "build", "-o", bridgeBin, "../cmd/mcp-bridge")
		build.Stderr = os.Stderr
		if err := build.Run(); err != nil {
			panic(err)
		}
		caFile = filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(caFile, mockmcp.CAPEM(), 0o600); err != nil {
			panic(err)
		}
		if runtime.GOOS == "windows" && binaryRuns() {
			remove, err := addToWindowsRootStore(caFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			defer remove()
		}
		return m.Run()
	}()
	if code == 0 {
		if err := goleak.Find(); err != nil {
			fmt.Fprintf(os.Stderr, "goroutines leaked: %v\n", err)
			code = 1
		}
	}
	os.Exit(code)
}

func addToWindowsRootStore(caFile string) (remove func(), err error) {
	block, _ := pem.Decode(mockmcp.CAPEM())
	thumbprint := fmt.Sprintf("%x", sha1.Sum(block.Bytes))
	if out, err := exec.Command("certutil", "-addstore", "-f", "Root", caFile).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("certutil -addstore Root: %v\n%s", err, out)
	}
	return func() {
		if out, err := exec.Command("certutil", "-delstore", "Root", thumbprint).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "certutil -delstore Root %s: %v\n%s", thumbprint, err, out)
		}
	}, nil
}

func binaryRuns() bool {
	return runtime.GOOS != "windows" || os.Getenv(systemSettingsEnv) == "1"
}

func requireBinary(t *testing.T) {
	t.Helper()
	if !binaryRuns() {
		t.Skip("on Windows the binary trusts the test CA only through the system root store; set " + systemSettingsEnv + "=1 to let the tests change it")
	}
}

type mode struct {
	name   string
	caFile bool
	start  func(t *testing.T, dir string, args []string) *process
}

var modes = []mode{
	binary(),
	{name: "inprocess", caFile: true, start: startInProcess},
}

func binary(env ...string) mode {
	return mode{name: "binary", start: func(t *testing.T, dir string, args []string) *process {
		return startBinary(t, dir, args, env)
	}}
}

func forEachMode(t *testing.T, f func(t *testing.T, m mode)) {
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) { f(t, m) })
	}
}

type transport struct {
	name      string
	config    string
	newServer func(testing.TB) *mockmcp.Server
}

var (
	streamableViaAuto = transport{"streamable", "", mockmcp.New}
	legacySSE         = transport{"legacy", "sse", mockmcp.NewLegacy}
)

func forEachTransport(t *testing.T, f func(t *testing.T, m mode, tr transport)) {
	for _, tr := range []transport{streamableViaAuto, legacySSE} {
		t.Run(tr.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, m mode) { f(t, m, tr) })
		})
	}
}

func (tr transport) start(t *testing.T, m mode, srv *mockmcp.Server) *host {
	t.Helper()
	return startBridge(t, m, srv.URL, tr.config)
}

type process struct {
	stdin  io.WriteCloser
	stdout io.Reader
	stderr *syncBuffer
	exited chan int
}

func startBinary(t *testing.T, dir string, args, env []string) *process {
	requireBinary(t)
	cmd := exec.Command(bridgeBin, args...)
	cmd.Env = append(os.Environ(),
		"SSL_CERT_FILE="+caFile,
		"HOME="+dir, "USERPROFILE="+dir,
		"HTTPS_PROXY=", "https_proxy=", "NO_PROXY=", "no_proxy=")
	cmd.Env = append(cmd.Env, env...)
	p := &process{stderr: &syncBuffer{}, exited: make(chan int, 1)}
	cmd.Stderr = p.stderr
	var err error
	if p.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	// cmd.StdoutPipe would be closed by Wait when the bridge exits, losing
	// output the test has not read yet.
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdoutR.Close() })
	p.stdout = stdoutR
	cmd.Stdout = stdoutW
	err = cmd.Start()
	stdoutW.Close()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		err := cmd.Wait()
		var exitErr *exec.ExitError
		switch {
		case err == nil:
			p.exited <- 0
		case errors.As(err, &exitErr):
			p.exited <- exitErr.ExitCode()
		default:
			p.exited <- -1
		}
	}()
	t.Cleanup(func() { cmd.Process.Kill() })
	return p
}

func startInProcess(t *testing.T, dir string, args []string) *process {
	return runApp(args, app.IO{AuthDir: filepath.Join(dir, "auth")})
}

func runApp(args []string, std app.IO) *process {
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	p := &process{stdin: stdinW, stdout: stdoutR, stderr: &syncBuffer{}, exited: make(chan int, 1)}
	std.Stdin, std.Stdout, std.Stderr = stdinR, stdoutW, p.stderr
	go func() {
		code := app.Run(context.Background(), args, std)
		stdoutW.Close()
		stdinR.Close()
		p.exited <- code
	}()
	return p
}

type host struct {
	t       *testing.T
	p       *process
	logFile string
	msgs    chan jsonrpc.Message
	backlog []jsonrpc.Message

	readDone  chan struct{}
	stdoutErr error
	exitCode  *int
}

func startBridge(t *testing.T, m mode, serverURL string, transport ...string) *host {
	t.Helper()
	fields := map[string]any{}
	if len(transport) > 0 && transport[0] != "" {
		fields["transport"] = transport[0]
	}
	return startBridgeWith(t, m, serverURL, fields)
}

// startBridgeWith starts the bridge with fields added to the config file.
func startBridgeWith(t *testing.T, m mode, serverURL string, fields map[string]any) *host {
	t.Helper()
	dir := t.TempDir()
	return startWithArgs(t, m, dir, "--config", writeConfig(t, m, dir, serverURL, fields))
}

func writeConfig(t *testing.T, m mode, dir, serverURL string, fields map[string]any) string {
	t.Helper()
	cfg := map[string]any{"server_url": serverURL}
	maps.Copy(cfg, fields)
	if m.caFile {
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), mockmcp.CAPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg["ca_file"] = "ca.pem"
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, mustJSON(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func startWithArgs(t *testing.T, m mode, dir string, args ...string) *host {
	t.Helper()
	logFile := filepath.Join(dir, "logs", "bridge.log")
	args = append([]string{"--log-file", logFile, "--debug"}, args...)
	h := &host{
		t:        t,
		p:        m.start(t, dir, args),
		logFile:  logFile,
		msgs:     make(chan jsonrpc.Message, 4096),
		readDone: make(chan struct{}),
	}
	go h.readStdout()
	t.Cleanup(func() {
		h.p.stdin.Close()
		h.wait()
		<-h.readDone
		if h.stdoutErr != nil {
			t.Errorf("stdout guard: %v", h.stdoutErr)
		}
		if t.Failed() {
			logs, _ := os.ReadFile(h.logFile)
			t.Logf("bridge stderr:\n%s\nbridge log:\n%s", h.p.stderr.String(), logs)
		}
	})
	return h
}

func (h *host) readStdout() {
	defer close(h.readDone)
	r := bufio.NewReaderSize(h.p.stdout, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] != '\n' {
			h.stdoutErr = fmt.Errorf("unterminated stdout data %q", line)
			return
		}
		if len(line) > 0 {
			msg, decodeErr := jsonrpc.DecodeMessage(bytes.TrimSpace(line))
			if decodeErr != nil {
				h.stdoutErr = fmt.Errorf("non-JSON-RPC stdout line %q: %v", line, decodeErr)
				io.Copy(io.Discard, r)
				return
			}
			h.msgs <- msg
		}
		if err != nil {
			return
		}
	}
}

func (h *host) send(raw string) {
	h.t.Helper()
	if _, err := io.WriteString(h.p.stdin, raw+"\n"); err != nil {
		h.t.Fatalf("write stdin: %v", err)
	}
}

func (h *host) sendMsg(msg jsonrpc.Message) {
	h.t.Helper()
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.send(string(data))
}

func (h *host) next(what string, match func(jsonrpc.Message) bool) jsonrpc.Message {
	h.t.Helper()
	for i, m := range h.backlog {
		if match(m) {
			h.backlog = slices.Delete(h.backlog, i, i+1)
			return m
		}
	}
	timeout := time.After(hangTimeout)
	for {
		select {
		case m := <-h.msgs:
			if match(m) {
				return m
			}
			h.backlog = append(h.backlog, m)
		case <-timeout:
			h.t.Fatalf("no %s on stdout; other messages: %s", what, describeAll(h.backlog))
			return nil
		}
	}
}

func (h *host) response(id any) *jsonrpc.Response {
	h.t.Helper()
	want := mustID(id)
	return h.next(fmt.Sprintf("response %v", id), func(m jsonrpc.Message) bool {
		r, ok := m.(*jsonrpc.Response)
		return ok && r.ID == want
	}).(*jsonrpc.Response)
}

func (h *host) request(method string) *jsonrpc.Request {
	h.t.Helper()
	return h.next(method, func(m jsonrpc.Message) bool {
		r, ok := m.(*jsonrpc.Request)
		return ok && r.Method == method
	}).(*jsonrpc.Request)
}

func (h *host) call(id any, method string, params any) *jsonrpc.Response {
	h.t.Helper()
	h.sendMsg(&jsonrpc.Request{ID: mustID(id), Method: method, Params: mustJSON(params)})
	return h.response(id)
}

func (h *host) initialize(version string) *jsonrpc.Response {
	h.t.Helper()
	res := h.call(0, "initialize", initializeParams(version))
	if res.Error != nil {
		h.t.Fatalf("initialize: %v", res.Error)
	}
	h.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return res
}

func (h *host) initializeFails() {
	h.t.Helper()
	res := h.call(0, "initialize", initializeParams("2025-06-18"))
	if e := wireError(res); e == nil || e.Code != jsonrpc.CodeInternalError {
		h.t.Fatalf("initialize = %s %v, want a -32603 error", res.Result, res.Error)
	}
}

func initializeParams(version string) map[string]any {
	return map[string]any{
		"protocolVersion": version,
		"clientInfo":      map[string]any{"name": "claude-ai", "version": "0.1.0"},
		"capabilities":    map[string]any{"elicitation": map[string]any{}, "roots": map[string]any{"listChanged": true}},
	}
}

func (h *host) logText() string {
	h.t.Helper()
	data, err := os.ReadFile(h.logFile)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

var logClass = regexp.MustCompile(`\bclass=(\S+)`)

func (h *host) errorClass() string {
	h.t.Helper()
	if m := logClass.FindStringSubmatch(h.logText()); m != nil {
		return m[1]
	}
	return ""
}

func (h *host) wait() int {
	h.t.Helper()
	if h.exitCode != nil {
		return *h.exitCode
	}
	select {
	case code := <-h.p.exited:
		h.exitCode = &code
		return code
	case <-time.After(hangTimeout):
		h.t.Fatalf("bridge still running after %v", hangTimeout)
		return -1
	}
}

func received(t *testing.T, srv *mockmcp.Server, what string, match func(jsonrpc.Message) bool) jsonrpc.Message {
	t.Helper()
	timeout := time.After(hangTimeout)
	for {
		select {
		case m := <-srv.Received:
			if match(m) {
				return m
			}
		case <-timeout:
			t.Fatalf("remote never received %s", what)
			return nil
		}
	}
}

func isMethod(method string) func(jsonrpc.Message) bool {
	return func(m jsonrpc.Message) bool {
		r, ok := m.(*jsonrpc.Request)
		return ok && r.Method == method
	}
}

func isResponse(id any) func(jsonrpc.Message) bool {
	want := mustID(id)
	return func(m jsonrpc.Message) bool {
		r, ok := m.(*jsonrpc.Response)
		return ok && r.ID == want
	}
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

func describeAll(msgs []jsonrpc.Message) string {
	var out []string
	for _, m := range msgs {
		data, _ := jsonrpc.EncodeMessage(m)
		out = append(out, string(data))
	}
	return fmt.Sprint(out)
}

type syncBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	written chan struct{}
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.written != nil {
		close(b.written)
		b.written = nil
	}
	return b.buf.Write(p)
}

// match waits until the buffer holds a match for re and returns it.
func (b *syncBuffer) match(t *testing.T, re *regexp.Regexp) []string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		b.mu.Lock()
		m := re.FindStringSubmatch(b.buf.String())
		if m == nil && b.written == nil {
			b.written = make(chan struct{})
		}
		written := b.written
		b.mu.Unlock()
		if m != nil {
			return m
		}
		select {
		case <-written:
		case <-deadline:
			t.Fatalf("no match for %s in:\n%s", re, b.String())
		}
	}
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// awaitReceived is received for mock handlers, which run outside the test
// goroutine and so cannot call t.Fatal. It returns nil when the test ends.
func awaitReceived(srv *mockmcp.Server, match func(jsonrpc.Message) bool) jsonrpc.Message {
	for {
		select {
		case m := <-srv.Received:
			if match(m) {
				return m
			}
		case <-srv.Done():
			return nil
		}
	}
}

func within[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(hangTimeout):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func readAll(r io.Reader) (string, error) {
	data, err := io.ReadAll(r)
	return string(data), err
}

func wireError(res *jsonrpc.Response) *jsonrpc.Error {
	var e *jsonrpc.Error
	if errors.As(res.Error, &e) {
		return e
	}
	return nil
}

// atHost returns raw with host in place of its host, keeping the port.
func atHost(t *testing.T, raw, host string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort(host, u.Port())
	return u.String()
}
