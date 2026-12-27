// Package app runs mcp-bridge: it parses flags, loads the config, opens the
// log, and relays MCP messages between stdio and the remote server.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nyanp/mcp-stdio-http-bridge/internal/bridge"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/browser"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/config"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/oauth"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/proxy"
	"github.com/nyanp/mcp-stdio-http-bridge/internal/tokenstore"
)

// version and buildDate are set at build time with -ldflags
// "-X github.com/nyanp/mcp-stdio-http-bridge/internal/app.version=...".
var (
	version   = "dev"
	buildDate = "unknown"
)

var TestedProtocolVersions = []string{"2025-06-18", "2025-11-25"}

const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

// IO is what the bridge reads, writes, and opens. The zero values of
// OpenBrowser and AuthDir select browser.Open and tokenstore.DefaultDir().
type IO struct {
	Stdin       io.ReadCloser
	Stdout      io.WriteCloser
	Stderr      io.Writer
	OpenBrowser func(url string) error
	AuthDir     string
}

// Run runs mcp-bridge with args and returns its exit code. It returns when
// stdin reaches EOF, ctx ends, or the remote connection fails.
func Run(ctx context.Context, args []string, std IO) int {
	fs := flag.NewFlagSet("mcp-bridge", flag.ContinueOnError)
	fs.SetOutput(std.Stderr)
	showVersion := fs.Bool("version", false, "print version information and exit")
	configPath := fs.String("config", "", "path to the config file (default: "+config.FileName+" next to the executable, then in the home directory)")
	logPath := fs.String("log-file", "", "path to the log file (default: "+filepath.Join("mcp-bridge-data", "<user id>", "logs", "mcp-bridge.log")+" in the executable's directory)")
	debugLog := fs.Bool("debug", false, "log the method and ID of every relayed message")
	resetAuth := fs.Bool("reset-auth", false, "delete the saved sign-in for the configured server and exit")
	authTimeout := fs.Duration("auth-timeout", 5*time.Minute, "how long to wait for the browser sign-in")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(std.Stderr, "unexpected arguments: %v\n", fs.Args())
		return ExitUsage
	}
	if *authTimeout <= 0 {
		fmt.Fprintln(std.Stderr, "--auth-timeout must be positive")
		return ExitUsage
	}
	if *showVersion {
		printVersion(std.Stdout)
		return ExitOK
	}
	if std.OpenBrowser == nil {
		std.OpenBrowser = browser.Open
	}
	if *resetAuth {
		return resetSignIn(*configPath, std)
	}

	if *logPath == "" {
		dir, err := dataDir()
		if err != nil {
			fmt.Fprintf(std.Stderr, "mcp-bridge: %v; put mcp-bridge.exe in a folder you can write to, or pass --log-file\n", err)
			return ExitError
		}
		*logPath = filepath.Join(dir, "logs", "mcp-bridge.log")
	}
	log, closeLog, err := openLog(*logPath, *debugLog)
	if err != nil {
		fmt.Fprintf(std.Stderr, "mcp-bridge: open log: %v\n", err)
		return ExitError
	}
	defer closeLog()

	if err := serve(ctx, *configPath, *authTimeout, std, log); err != nil {
		log.Error("exiting", "err", err)
		fmt.Fprintf(std.Stderr, "mcp-bridge: %v\n", err)
		return ExitError
	}
	return ExitOK
}

func serve(ctx context.Context, configPath string, authTimeout time.Duration, std IO, log *slog.Logger) error {
	configPath, cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	log.Info("starting", "version", version, "config", configPath, "server_url", cfg.ServerURL().Redacted(), "ca_file", cfg.CAFile(), "transport", cfg.Transport(),
		"insecure_skip_tls_verify", cfg.InsecureSkipTLSVerify())
	if cfg.InsecureSkipTLSVerify() {
		log.Warn("TLS certificate verification is disabled by insecure_skip_tls_verify; nothing protects this connection against interception")
	}

	client := bridge.NewHTTPClient(bridge.ClientOptions{
		Proxy:                 proxy.PerHost(log),
		RootCAs:               cfg.RootCAs(),
		Log:                   log,
		InsecureSkipTLSVerify: cfg.InsecureSkipTLSVerify(),
	})
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	notify := stderrNotices(ctx, std.Stderr, log)
	session := oauth.NewSession(client, oauth.Options{
		ServerURL:         cfg.ServerURL().String(),
		ClientMetadataURL: cfg.ClientMetadataURL(),
		Store:             std.store(),
		OpenBrowser:       std.OpenBrowser,
		Notify:            notify,
		AuthTimeout:       authTimeout,
		OnFatal:           stop,
		Version:           version,
		Log:               log,
	})
	local, err := (&mcp.IOTransport{Reader: std.Stdin, Writer: std.Stdout}).Connect(ctx)
	if err != nil {
		return err
	}
	authed := oauth.NewClient(client, session)
	var remote mcp.Connection
	switch cfg.Transport() {
	case config.TransportStreamableHTTP:
		remote = bridge.NewRemote(cfg.ServerURL().String(), authed, log)
	case config.TransportSSE:
		remote = bridge.NewLegacySSE(cfg.ServerURL(), authed, log)
	default:
		remote = bridge.NewAuto(cfg.ServerURL(), authed, log)
	}
	err = bridge.Relay(ctx, local, remote, log)
	if cause := context.Cause(ctx); errors.Is(cause, oauth.ErrSecurity) {
		return cause
	}
	if err == nil || errors.Is(err, context.Canceled) {
		log.Info("stopped")
		return nil
	}
	return err
}

func loadConfig(path string) (string, config.Config, error) {
	if path == "" {
		p, err := config.DefaultPath()
		if err != nil {
			return "", config.Config{}, fmt.Errorf("load config: %w", err)
		}
		path = p
	}
	cfg, err := config.Load(path)
	if err != nil {
		return path, config.Config{}, fmt.Errorf("load config: %w", err)
	}
	return path, cfg, nil
}

func (std IO) store() *tokenstore.Store {
	if std.AuthDir != "" {
		return tokenstore.New(std.AuthDir)
	}
	return tokenstore.Default()
}

func resetSignIn(configPath string, std IO) int {
	_, cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(std.Stderr, "mcp-bridge: %v\n", err)
		return ExitError
	}
	server := cfg.ServerURL().Redacted()
	existed, err := std.store().Delete(cfg.ServerURL().String())
	switch {
	case err != nil:
		fmt.Fprintf(std.Stderr, "mcp-bridge: delete the saved sign-in for %s: %v\n", server, err)
		return ExitError
	case existed:
		fmt.Fprintf(std.Stderr, "mcp-bridge: deleted the saved sign-in for %s\n", server)
	default:
		fmt.Fprintf(std.Stderr, "mcp-bridge: no saved sign-in for %s\n", server)
	}
	return ExitOK
}

func dataDir() (string, error) {
	exeDir, err := config.ExeDir()
	if err != nil {
		return "", fmt.Errorf("cannot create data directory: %w", err)
	}
	return config.DataDir(exeDir)
}

func openLog(path string, debugLevel bool) (*slog.Logger, func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	level := slog.LevelInfo
	if debugLevel {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: level})).With("pid", os.Getpid())
	return log, func() { f.Close() }, nil
}

func printVersion(w io.Writer) {
	commit, commitTime := "unknown", "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				commit = s.Value
			case "vcs.time":
				commitTime = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					commit += "-dirty"
				}
			}
		}
	}
	fmt.Fprintf(w, "mcp-bridge %s\n", version)
	fmt.Fprintf(w, "commit: %s\n", commit)
	fmt.Fprintf(w, "commit time: %s\n", commitTime)
	fmt.Fprintf(w, "built: %s\n", buildDate)
	fmt.Fprintf(w, "go: %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(w, "mcp protocol versions (tested): %s\n", strings.Join(TestedProtocolVersions, ", "))
}

// stderrNotices writes each line to stderr from a goroutine of its own, so a
// host that stops reading stderr cannot hold up sign-in or shutdown. A line
// that does not fit behind a stalled write is dropped; the log has it too.
func stderrNotices(ctx context.Context, stderr io.Writer, log *slog.Logger) func(string) {
	lines := make(chan string, 8)
	go func() {
		for {
			select {
			case line := <-lines:
				fmt.Fprintf(stderr, "mcp-bridge: %s\n", line)
			case <-ctx.Done():
				return
			}
		}
	}()
	return func(line string) {
		select {
		case lines <- line:
		default:
			log.Warn("stderr is not being read; dropped a notice")
		}
	}
}
