# mcp-stdio-http-bridge

`mcp-bridge` connects Claude Desktop to one remote MCP server. Claude Desktop runs it as a stdio MCP server, and it relays each JSON-RPC message to an HTTPS endpoint over Streamable HTTP or the older HTTP+SSE transport of MCP 2024-11-05.

When the server requires OAuth, the bridge signs in through the default browser, as `mcp-remote` does. It is a proof of concept.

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
- `--log-file PATH` writes logs here. The default is `%LocalAppData%\ExampleCo\McpBridge\logs\mcp-bridge.log`. `ExampleCo` is a placeholder for the company name.
- `--debug` logs the method and ID of each message. It never logs parameters or results.
- `--version` prints the version, commit, build time, Go version, and tested MCP protocol versions.
- `--auth-timeout DURATION` limits how long a browser sign-in may take. The default is `5m`. After a failed sign-in, the bridge opens no browser again until it restarts.
- `--reset-auth` deletes the saved sign-in for the configured server and exits. Sign-ins are saved per server URL in `mcp-bridge-data\<user SID>\auth` next to the executable, encrypted with DPAPI for the current user. Only that user can open the folder. If the executable's folder is read-only, the bridge cannot save sign-ins, signs in again at each start, and logs which folder it could not create.

stdout carries only MCP messages. The bridge exits with 0 when stdin closes, 1 on a config error, a fatal remote error, or a sign-in that fails a security check, and 2 on bad arguments.

The integration tests drive the bridge over stdio in two ways: the built binary as a child process, and `app.Run` in the test process. Both talk to `integration/mockmcp`, a scripted HTTPS server with a test CA that speaks either transport. The in-process bridge trusts that CA through `ca_file`. The binary trusts it through the system store: `SSL_CERT_FILE` on Unix, and on Windows the machine root store. The tests change that store, and the user's proxy settings, only when `MCP_BRIDGE_TEST_SYSTEM_SETTINGS=1`, which the Windows CI job sets. OAuth tests run only in process, against `integration/mockoauth` with a simulated browser.

## Config

Without `--config`, the bridge reads `mcp-bridge-config.json` from the executable's directory, or else from the user's home directory. The first file that exists must be valid.

```json
{"server_url": "https://customer.example.com/mcp", "ca_file": "corporate-ca.pem", "transport": "auto"}
```

`server_url` must be an absolute `https` URL. It can have a port from 1 to 65535 and a path. It cannot have user info, a query, or a fragment. Keys must match exactly, and the bridge rejects unknown keys.

`ca_file` is optional. It names a PEM file of CA certificates that the bridge trusts in addition to the Windows certificate store. A relative path is relative to the config file. The file must contain only `CERTIFICATE` blocks.

When `HTTPS_PROXY` is set, the bridge uses that proxy unless `NO_PROXY` matches the server. Otherwise it uses the Windows proxy settings, including automatic detection and PAC files. Proxies that require NTLM or Kerberos authentication are not supported. Sign-in requests to the authorization server use the same proxy and trust the same certificates as requests to the server.

`client_metadata_url` is optional. It is the `https` URL of an OAuth client ID metadata document. If the authorization server supports these documents, the URL is the bridge's client ID. Otherwise the bridge registers a client with dynamic client registration. The document must allow the redirect URI `http://127.0.0.1:{port}/oauth/callback`, and the log shows the port in use.

`transport` is optional:

- `auto` (default) sends `initialize` as Streamable HTTP. If the server answers with a 4xx status other than 401 or 403, the bridge opens an SSE stream at the same URL instead. The log names the transport it chose.
- `streamable-http` uses only Streamable HTTP.
- `sse` uses only the HTTP+SSE transport. The bridge posts messages only to an `https` URL on the same host and port as `server_url`. If the SSE stream ends, the bridge fails open requests and exits with 1.
