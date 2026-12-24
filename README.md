# ServerMCP

[![CI](https://github.com/Scluzlep/server-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Scluzlep/server-mcp/actions/workflows/ci.yml)
[![Release](https://github.com/Scluzlep/server-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/Scluzlep/server-mcp/actions/workflows/release.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Scluzlep/server-mcp)](./go.mod)

A lightweight, single-binary **Go** MCP server and web console for managing local and SSH-connected server fleets, with configurable **ProxyJump** routing and **Cloudflare Zero Trust Access** authentication.

## Key Features

- **Streamable HTTP MCP (`/mcp`)** built on the official `github.com/modelcontextprotocol/go-sdk`, compatible with Cloudflare Tunnel (`DisableLocalhostProtection: true`, stateless JSON responses).
- **Cloudflare Zero Trust Access JWT Verification**:
  - Verifies `Cf-Access-Jwt-Assertion` against `${TEAM_DOMAIN}/cdn-cgi/access/certs` JWKS (`iss` + `aud`).
  - Supports both **User OAuth/OIDC JWTs** (`email` + `sub`) and **Service Token JWTs** (`common_name` + `sub`).
  - `ACCESS_LOCAL_DEV=true` only applies to `localhost`/`127.0.0.1`/`::1` requests **without** `Cf-Connecting-Ip` (cannot be bypassed through a tunnel).
- **Dynamic Node & Jump-Host Routing**:
  - Store nodes in `NODES_FILE` (or seed via `NODES_JSON`) and add/edit/remove machines at runtime via MCP tools or the built-in Web UI (`/`).
  - Assign any SSH node as a `jump_host` (OpenSSH `-J` `ProxyJump` with `ControlMaster` connection reuse), and override routes per tool call via `via` (`default`, `direct`, `<node_id>`, or `user@host[:port]`).
- **Audit Logging**: Records every tool and Web UI action in JSONL (`AUDIT_LOG_FILE`) or structured stdout logs.

## MCP Tools

| Tool | Mode | Description |
|---|---|---|
| `node_list` | Read-only | List registered nodes and resolved default jump routes |
| `node_upsert` | Mutating | Add or update a node (host, port, user, `jump_host`, tags, services) |
| `node_remove` | Mutating | Remove a node (protects jump-host dependencies unless `force=true`) |
| `node_test` | Read-only | Concurrently test reachability & latency across one or all nodes |
| `server_system_status` | Read-only | Collect OS, uptime, load, memory, disk, and Tailscale status |
| `server_service_status` | Read-only | Inspect systemd units and Docker containers |
| `server_service_logs` | Read-only | Read `journalctl` or `docker logs` |
| `server_service_action` | Mutating | `start`, `stop`, `restart`, or `reload` a systemd unit or Docker container |
| `server_exec` | Mutating | Run a shell command with timeout, route override, and bounded output |
| `server_read_file` | Read-only | Read a file, line range, or tail |
| `server_write_file` | Mutating | Atomically write a file with optional timestamped backup |

## Installation

### 1. Prebuilt Binaries (GitHub Releases)

Download the archive for your OS/architecture (`linux/amd64`, `linux/arm64`, `linux/armv7`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`) from [GitHub Releases](https://github.com/Scluzlep/server-mcp/releases/latest).

### 2. `go install`

```bash
go install github.com/Scluzlep/server-mcp/cmd/servermcp@latest
```

### 3. Build from Source

```bash
git clone https://github.com/Scluzlep/server-mcp.git
cd server-mcp

cp .env.example .env
cp nodes.example.json nodes.json
go run ./cmd/servermcp --env-file .env

# Static linux/arm64 build (e.g. Raspberry Pi)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/servermcp-linux-arm64 ./cmd/servermcp
```

## Environment Variables

See [`.env.example`](./.env.example), [`nodes.example.json`](./nodes.example.json), and [`deploy/servermcp.service.example`](./deploy/servermcp.service.example).

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDR` | `127.0.0.1:8787` | HTTP bind address |
| `TEAM_DOMAIN` | _(empty)_ | Cloudflare Access team domain (`https://<team>.cloudflareaccess.com`) |
| `POLICY_AUD` | _(empty)_ | Cloudflare Access Application Audience (AUD) tag |
| `ACCESS_ALLOW_SERVICE_TOKENS` | `true` | Allow CF Access Service Token JWTs (`common_name` claim) |
| `ACCESS_LOCAL_DEV` | `false` | Allow local `localhost`/`127.0.0.1` bypass when `Cf-Connecting-Ip` is absent |
| `MCP_BEARER_TOKEN` | _(empty)_ | Optional fallback `Authorization: Bearer` token |
| `NODES_FILE` | `./nodes.json` | Persistent JSON node inventory path |
| `NODES_JSON` | _(empty)_ | Optional JSON array used to seed `NODES_FILE` if missing |
| `AUDIT_LOG_FILE` | _(empty)_ | Optional JSONL audit file path |
| `SSH_CONTROL_DIR` | `/tmp/servermcp-ssh` | OpenSSH `ControlMaster` socket directory |
| `DEFAULT_EXEC_TIMEOUT_SEC` | `30` | Default command timeout (`1..300`) |
| `MAX_OUTPUT_BYTES` | `65536` | Per-stream output limit (`4096..1048576`) |
| `ALLOW_CONFIG_MUTATIONS` | `true` | Enable/disable runtime node add/edit/delete |

## Cloudflare Tunnel + Zero Trust Access Setup

1. Keep `LISTEN_ADDR=127.0.0.1:8787`.
2. In **Cloudflare Zero Trust -> Networks -> Tunnels**, add a Public Hostname (e.g. `mcp.example.com`) pointing to `http://127.0.0.1:8787`.
3. In **Access -> Applications**, create a **Self-hosted** application for `mcp.example.com`:
   - Add an **Allow** policy for your user email and/or a **Service Auth** policy with a Cloudflare Access Service Token (for headless CLI / IDE MCP clients passing `CF-Access-Client-Id` & `CF-Access-Client-Secret`).
   - For AI clients using OAuth (ChatGPT, Gemini, etc.), enable **Managed OAuth** under the application's advanced settings and add your client's redirect URI to **Allowed Redirect URIs**.
4. Copy the Team Domain (`https://<team>.cloudflareaccess.com`) and Application **AUD** tag into `TEAM_DOMAIN` and `POLICY_AUD`, set `ACCESS_LOCAL_DEV=false`, and restart `servermcp`.

### Connecting AI Clients (Managed OAuth / Manual DCR)

If a client (such as Gemini custom MCP connector) fails automatic Dynamic Client Registration and asks for an OAuth `client_id` and `client_secret`, register one directly against Cloudflare Access's DCR endpoint using the redirect URI shown by the client:

```bash
curl -sS -X POST "https://<your-team>.cloudflareaccess.com/cdn-cgi/access/oauth/registration" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "My MCP Client",
    "redirect_uris": ["<client-redirect-uri>"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "client_secret_post",
    "resource": "https://mcp.example.com/mcp"
  }'
```

Use the returned `client_id` and `client_secret` in your MCP client configuration.

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE).
