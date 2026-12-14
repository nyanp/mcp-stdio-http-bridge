# mcp-stdio-http-bridge

`mcp-bridge` connects Claude Desktop to one remote MCP server. Claude Desktop runs it as a stdio MCP server, and it relays each JSON-RPC message to an HTTPS Streamable HTTP endpoint.

It is an unauthenticated proof of concept.

## Build, run, test

`scripts/ci.sh` runs each CI step the same way locally and in GitHub Actions. Go comes from the `toolchain` line in `go.mod`.

```sh
scripts/ci.sh build        # dist/mcp-bridge.exe for windows/amd64
scripts/ci.sh test         # unit and integration tests
scripts/ci.sh check        # gofmt, go mod tidy, vet, System32-only DLL loads, staticcheck, govulncheck, licenses
scripts/ci.sh test-race    # needs a C compiler, for example CC="zig cc"
scripts/ci.sh dist         # reproducible build, binary govulncheck, CycloneDX SBOM, SHA256SUMS
```

Put `mcp-bridge.exe` in a folder you can write to, and add it to `claude_desktop_config.json`:

```json
{"mcpServers": {"my-product": {"command": "C:\\Users\\you\\mcp-bridge\\mcp-bridge.exe"}}}
```

Logs and other data go to `mcp-bridge-data\<user SID>\` in the executable's folder, and only that user can open them. The bridge exits with an error if it cannot create that folder.

Flags:

- `--config PATH` reads this config file.
- `--log-file PATH` writes logs here. The default is `mcp-bridge-data\<user SID>\logs\mcp-bridge.log` in the executable's folder.
- `--debug` logs the method and ID of each message. It never logs parameters or results.
- `--version` prints the version, commit, build time, Go version, and tested MCP protocol versions.

stdout carries only MCP messages. The bridge exits with 0 when stdin closes, 1 on a config or fatal remote error, and 2 on bad arguments.

The integration tests drive the bridge over stdio in two ways: the built binary as a child process, and `app.Run` in the test process. Both talk to `integration/mockmcp`, a scripted HTTPS server with a test CA. The in-process bridge trusts that CA through `ca_file`. The binary trusts it through the system store: `SSL_CERT_FILE` on Unix, and on Windows the machine root store. The tests change that store, and the user's proxy settings, only when `MCP_BRIDGE_TEST_SYSTEM_SETTINGS=1`, which the Windows CI job sets.

## Config

Without `--config`, the bridge reads `mcp-bridge-config.json` from the executable's directory, or else from the user's home directory. The first file that exists must be valid.

```json
{"server_url": "https://customer.example.com/mcp", "ca_file": "corporate-ca.pem"}
```

`server_url` must be an absolute `https` URL. It can have a port from 1 to 65535 and a path. It cannot have user info, a query, or a fragment. Keys must match exactly, and the bridge rejects unknown keys.

`ca_file` is optional. It names a PEM file of CA certificates that the bridge trusts in addition to the Windows certificate store. A relative path is relative to the config file. The file must contain only `CERTIFICATE` blocks.

The bridge connects directly to a loopback server. Otherwise, when `HTTPS_PROXY` is set, it uses that proxy unless `NO_PROXY` matches the server. Otherwise it uses the Windows proxy settings, including automatic detection and PAC files. Proxies that require NTLM or Kerberos authentication are not supported.
