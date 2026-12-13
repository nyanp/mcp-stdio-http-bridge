// Command mcp-bridge exposes a remote Streamable HTTP MCP server to an MCP
// host, such as Claude Desktop, over stdio.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/nyanp/mcp-stdio-http-bridge/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := app.Run(ctx, os.Args[1:], app.IO{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr})
	stop()
	os.Exit(code)
}
