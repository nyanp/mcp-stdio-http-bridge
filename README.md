# mcp-stdio-http-bridge

`mcp-bridge` connects Claude Desktop to one remote MCP server. Claude Desktop runs it as a stdio MCP server, and it relays each JSON-RPC message to an HTTPS endpoint over Streamable HTTP or the older HTTP+SSE transport of MCP 2024-11-05.

When the server requires OAuth, the bridge signs in through the default browser, as `mcp-remote` does. It is a proof of concept.

## Build, run, test

`scripts/ci.sh` runs each CI step the same way locally and in GitHub Actions. Go comes from the `toolchain` line in `go.mod`.

```sh
scripts/ci.sh build        # dist/mcp-bridge.exe for windows/amd64
scripts/ci.sh test         # unit and integration tests
scripts/ci.sh check        # gofmt, go mod tidy, vet, System32-only DLL loads, staticcheck, govulncheck, licenses
scripts/ci.sh test-race    # needs a C compiler, for example CC="zig cc"
scripts/ci.sh dist         # reproducible build, binary govulncheck, CycloneDX SBOM, license notices, zip, SHA256SUMS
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
- `--auth-timeout DURATION` limits how long a browser sign-in may take. The default is `5m`. After a failed sign-in, the bridge opens no browser again until it restarts.
- `--reset-auth` deletes the saved sign-in for the configured server and exits. Sign-ins are saved per server URL in `mcp-bridge-data\<user SID>\auth` next to the executable, encrypted with DPAPI for the current user.

stdout carries only MCP messages. The bridge exits with 0 when stdin closes, 1 on a config error, a fatal remote error, or a sign-in that fails a security check, and 2 on bad arguments.

The integration tests drive the bridge over stdio in two ways: the built binary as a child process, and `app.Run` in the test process. Both talk to `integration/mockmcp`, a scripted HTTPS server with a test CA that speaks either transport. The in-process bridge trusts that CA through `ca_file`. The binary trusts it through the system store: `SSL_CERT_FILE` on Unix, and on Windows the machine root store. The tests change that store, and the user's proxy settings, only when `MCP_BRIDGE_TEST_SYSTEM_SETTINGS=1`, which the Windows CI job sets. OAuth tests run only in process, against `integration/mockoauth` with a simulated browser.

## Config

Without `--config`, the bridge reads `mcp-bridge-config.json` from the executable's directory, or else from the user's home directory. The first file that exists must be valid. It and the `ca_file` below must be UTF-8, with or without a byte order mark.

```json
{"server_url": "https://customer.example.com/mcp", "ca_file": "corporate-ca.pem", "transport": "auto"}
```

`server_url` must be an absolute `https` URL. It can have a port from 1 to 65535 and a path. It cannot have user info, a query, or a fragment. Keys must match exactly, and the bridge rejects unknown keys.

`ca_file` is optional. It names a PEM file of CA certificates that the bridge trusts in addition to the Windows certificate store. A relative path is relative to the config file. The file must contain only `CERTIFICATE` blocks.

A server certificate with no DNS name in its subject alternative names is matched by its subject common name, as mcp-remote does. The certificate must still come from a CA the bridge trusts, the host must not be an IP address, and a certificate that carries any DNS name is matched by those names alone. The log names each host matched this way.

`insecure_skip_tls_verify` is optional and defaults to `false`. When it is `true`, the bridge accepts any server certificate for the MCP server and for sign-in. It still verifies an HTTPS proxy. Nothing then protects the connection against interception, so use it only against a server whose certificate you cannot fix or trust, and prefer `ca_file`. The log warns at every start.

The bridge uses `HTTPS_PROXY` and `NO_PROXY` if `HTTPS_PROXY` is set, and otherwise the Windows proxy settings, including PAC files. It chooses the route once for each host and logs it, so sign-in requests to an authorization server on another host get that host's route. It does not support NTLM or Kerberos proxy authentication. Sign-in requests trust the same certificates.

`client_metadata_url` is optional. It is the `https` URL of an OAuth client ID metadata document. If the authorization server supports these documents, the URL is the bridge's client ID. Otherwise the bridge registers a client with dynamic client registration. The document must allow the redirect URI `http://127.0.0.1:{port}/oauth/callback`, and the log shows the port in use.

`headers` is optional. It is an object of extra headers to send with every request to the MCP server, for a server that wants an API key, a gateway token, or a tenant name. `${NAME}` in a value is replaced by the environment variable `NAME`, so a credential can stay out of the config file; a variable that is unset or empty is an error, and nothing else is expanded.

```json
{"server_url": "https://customer.example.com/mcp", "headers": {"X-Tenant": "acme", "Authorization": "Bearer ${MCP_TOKEN}"}}
```

A name must be a token of letters, digits, and ``!#$%&'*+-.^_`|~``, and two names that differ only in case are an error. A value cannot be empty, contain a control character, or begin or end with a space or a tab. The bridge refuses the headers it sets itself and the ones a value would break: `Accept`, `Accept-Encoding`, `Connection`, `Content-Length`, `Content-Type`, `Host`, `Keep-Alive`, `Last-Event-ID`, `Mcp-Protocol-Version`, `Mcp-Session-Id`, any `Proxy-` header, `TE`, `Trailer`, `Transfer-Encoding`, and `Upgrade`. `Authorization` and `Cookie` are allowed; a `Cookie` is sent in addition to the cookies the server itself set.

These headers go to the MCP server alone, never to an authorization server, to metadata, or to a token or client registration endpoint, even when one of those shares the MCP server's host. If the server answers 401 anyway, the browser sign-in runs as usual, and from then on the access token replaces a configured `Authorization` header. The log names the configured headers with `--debug`, and never their values.

`transport` is optional:

- `auto` (default) sends `initialize` as Streamable HTTP. If the server answers with a 4xx status other than 401 or 403, the bridge opens an SSE stream at the same URL instead. The log names the transport it chose.
- `streamable-http` uses only Streamable HTTP.
- `sse` uses only the HTTP+SSE transport. The bridge posts messages only to an `https` URL on the same host and port as `server_url`. If the SSE stream ends, the bridge fails open requests and exits with 1.

On either transport the bridge keeps the cookies the MCP server sets in memory, never on disk, and sends them back to that server's scheme, host, and port alone, so a load balancer that pins the session by cookie keeps routing to the same node.

## License

MIT
