// Package bridge relays MCP JSON-RPC messages between a local connection
// (stdio) and a remote Streamable HTTP MCP server.
package bridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Relay copies messages in both directions until either side ends. When
// the local side reaches EOF, which is how the MCP host signals shutdown,
// it returns the error from closing the remote side, which is nil unless
// the remote connection failed. Otherwise it returns the first error. It
// closes both connections and returns after both copy loops stop.
func Relay(ctx context.Context, local, remote mcp.Connection, log *slog.Logger) error {
	errc := make(chan error, 2)
	go func() {
		err := pump(ctx, local, remote, "local->remote", log)
		if errors.Is(err, io.EOF) {
			err = nil
		}
		errc <- err
	}()
	go func() { errc <- pump(ctx, remote, local, "remote->local", log) }()
	err := <-errc
	if closeErr := remote.Close(); err == nil {
		err = closeErr
	}
	local.Close()
	<-errc
	return err
}

func pump(ctx context.Context, src, dst mcp.Connection, dir string, log *slog.Logger) error {
	for {
		msg, err := src.Read(ctx)
		if err != nil {
			return err
		}
		log.Debug("relay", "dir", dir, "msg", describe(msg))
		if err := dst.Write(ctx, msg); err != nil {
			return err
		}
	}
}

func describe(msg jsonrpc.Message) string {
	switch m := msg.(type) {
	case *jsonrpc.Request:
		if m.IsCall() {
			return fmt.Sprintf("request %v %s", m.ID.Raw(), m.Method)
		}
		return "notification " + m.Method
	case *jsonrpc.Response:
		return fmt.Sprintf("response %v", m.ID.Raw())
	}
	return "unknown"
}
