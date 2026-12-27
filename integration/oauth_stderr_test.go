package integration

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/nyanp/mcp-stdio-http-bridge/integration/mockmcp"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
)

type blockingStderr struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockingStderr) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("could not open the browser")) {
		w.once.Do(func() {
			close(w.entered)
		})
		<-w.release
	}
	return len(p), nil
}

func TestOAuthStalledStderrDoesNotHoldShutdown(t *testing.T) {
	e := newAuthEnv(t, map[string]string{
		"transport": "streamable-http",
	})
	e.browser.refuseToOpen(errors.New("no default browser"))

	stderr := &blockingStderr{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.Copy(io.Discard, stdoutR)
	}()

	exited := make(chan int, 1)
	go func() {
		code := app.Run(context.Background(), []string{
			"--config", e.cfg,
			"--log-file", filepath.Join(e.dir, "bridge.log"),
			"--auth-timeout", "1s",
		}, app.IO{
			Stdin:       stdinR,
			Stdout:      stdoutW,
			Stderr:      stderr,
			OpenBrowser: e.browser.open,
			AuthDir:     e.authDir,
		})
		_ = stdoutW.Close()
		_ = stdinR.Close()
		exited <- code
	}()

	finished := false
	defer func() {
		close(stderr.release)
		_ = stdinW.Close()

		if !finished {
			within(t, "bridge exit after releasing stderr", exited)
		}

		_ = stdoutR.Close()
		within(t, "stdout drain", drained)
	}()

	msg, err := jsonrpc.EncodeMessage(
		mockmcp.Request(0, "initialize", initParams()),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdinW.Write(append(msg, '\n')); err != nil {
		t.Fatal(err)
	}

	within(t, "browser launch attempt", e.browser.attempts)
	within(t, "blocked browser failure warning", stderr.entered)

	// The OAuth goroutine is now inside the new warning write.
	// EOF must still allow the bridge to shut down.
	if err := stdinW.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-exited:
		finished = true
		if code != app.ExitOK {
			t.Fatalf("exit code = %d, want 0 after stdin EOF", code)
		}
	case <-time.After(hangTimeout):
		t.Error("stdin EOF did not stop the bridge while the browser failure warning was blocked on stderr")
	}
}
