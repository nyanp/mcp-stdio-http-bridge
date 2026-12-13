# mcp-stdio-http-bridge

`mcp-bridge` connects Claude Desktop to one remote MCP server. Claude Desktop runs it as a stdio MCP server, and it relays each JSON-RPC message to an HTTPS Streamable HTTP endpoint.

It is an unauthenticated proof of concept.

## Build, run, test

`scripts/ci.sh` runs each CI step the same way locally and in GitHub Actions. Go comes from the `toolchain` line in `go.mod`.

```sh
scripts/ci.sh build        # dist/mcp-bridge.exe for windows/amd64
scripts/ci.sh test         # unit and integration tests
scripts/ci.sh check        # gofmt, go mod tidy, vet, staticcheck, govulncheck, licenses
scripts/ci.sh test-race    # needs a C compiler, for example CC="zig cc"
scripts/ci.sh dist         # reproducible build, binary govulncheck, CycloneDX SBOM, SHA256SUMS
```

Add the binary to `claude_desktop_config.json`:

```json
{"mcpServers": {"my-product": {"command": "C:\\Program Files\\ExampleCo\\McpBridge\\mcp-bridge.exe"}}}
```

Flags:

- `--config PATH` reads this config file.
- `--log-file PATH` writes logs here. The default is `%LocalAppData%\ExampleCo\McpBridge\logs\mcp-bridge.log`.
- `--debug` logs the method and ID of each message. It never logs parameters or results.
- `--version` prints the version, commit, build time, Go version, and tested MCP protocol versions.

stdout carries only MCP messages. The bridge exits with 0 when stdin closes, 1 on a config or fatal remote error, and 2 on bad arguments.

The integration tests drive the bridge over stdio in two ways: the built binary as a child process, and `app.Run` in the test process. Both talk to `integration/mockmcp`, a scripted HTTPS server with a test CA. The binary trusts that CA through `SSL_CERT_FILE`, which Go reads only on Unix, so Windows runs only the in-process tests.

## Config

The bridge reads `%LocalAppData%\ExampleCo\McpBridge\config.json`. If that file does not exist, it reads `%ProgramData%\ExampleCo\McpBridge\config.json`. `ExampleCo` is a placeholder for the company name.

```json
{"server_url": "https://customer.example.com/mcp"}
```

`server_url` must be an absolute `https` URL. It can have a port from 1 to 65535 and a path. It cannot have user info, a query, or a fragment. Keys must match exactly, and the bridge rejects unknown keys.
