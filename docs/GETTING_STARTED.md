![opnsense-mcp](assets/logo.png)

# Getting Started

This guide is optimized for first run.

## Choose Your Mode

- `STDIO`: local process started by your MCP client (Cursor, Claude Code, Continue).
- Streamable HTTP: centralized network service over HTTPS at `/mcp`, for shared access.

If you are unsure, start with `STDIO`.

## Prerequisites

- Python 3.12+
- `uv`
- OPNsense API key/secret with required permissions
- Network reachability to the firewall host

## Base Setup (both modes)

```bash
uv venv
source .venv/bin/activate
uv pip install -r requirements.txt
cp examples/.env.example ~/.env
```

Set credentials in `~/.env`:

```env
OPNSENSE_API_KEY=your_api_key
OPNSENSE_API_SECRET=your_api_secret
OPNSENSE_FIREWALL_HOST=your.firewall.host
# HTTP transports only; stdio ignores it. Generate with: openssl rand -hex 32
MCP_SECRET_KEY=
```

The firewall's TLS certificate is always verified, so `OPNSENSE_FIREWALL_HOST` must be a name the certificate covers. For a private CA or a self-signed certificate, set `OPNSENSE_CA_BUNDLE`; see [`deploy/TLS.md`](../deploy/TLS.md#connection-to-the-firewall).

## Mode 1: STDIO

Use `mcp_start.sh` in your MCP client config.

### Cursor

File: `~/.cursor/mcp.json`

```json
{
  "mcpServers": {
    "opnsense-mcp": {
      "command": "/bin/bash",
      "args": ["/absolute/path/to/opnsense-mcp/mcp_start.sh"],
      "cwd": "/absolute/path/to/opnsense-mcp"
    }
  }
}
```

### Claude Code

File: your Claude Code MCP config file (`mcpServers` section)

```json
{
  "mcpServers": {
    "opnsense-mcp": {
      "command": "/bin/bash",
      "args": ["/absolute/path/to/opnsense-mcp/mcp_start.sh"],
      "cwd": "/absolute/path/to/opnsense-mcp"
    }
  }
}
```

### Continue

File: `~/.continue/mcp.json`

```json
{
  "mcpServers": {
    "opnsense-mcp": {
      "command": "/bin/bash",
      "args": ["/absolute/path/to/opnsense-mcp/mcp_start.sh"],
      "cwd": "/absolute/path/to/opnsense-mcp"
    }
  }
}
```

Restart your client after changes.

## Mode 2: Streamable HTTP (Centralized)

For long-lived shared service on Linux (Podman + quadlet + Caddy):

```bash
sudo bash deploy/install.sh
```

Client endpoint:

```text
https://<your-hostname>/mcp
```

There is no `/sse` endpoint and no `/health` route on the deployed container.

Every request must send `Authorization: Bearer <MCP_SECRET_KEY>`. The server
refuses to start on an HTTP transport when the key is blank or a placeholder.

Read before production:

- [`docs/CENTRALIZED_DEPLOY_SPEC.md`](CENTRALIZED_DEPLOY_SPEC.md)
- [`../deploy/README.md`](../deploy/README.md)
- [`../deploy/TLS.md`](../deploy/TLS.md)

## Fast Validation

- `STDIO`: start your client and run a simple prompt: `show system status`
- Streamable HTTP: verify `/mcp` is reachable from the MCP client and run the same prompt

## Troubleshooting

- Missing Python deps: `uv pip install -r requirements.txt`
- Credentials not loading: verify `~/.env` values and file permissions (`chmod 600 ~/.env`)
- Script permissions: `chmod +x mcp_start.sh`
- HTTPS issues: check cert paths and hostname in `deploy/TLS.md`

## Next Docs

- Tool reference: [`REFERENCE/FUNCTION_REFERENCE.md`](REFERENCE/FUNCTION_REFERENCE.md)
- Claude Code specifics: [`CLAUDE_CODE_INTEGRATION.md`](CLAUDE_CODE_INTEGRATION.md)
- Examples: [`EXAMPLES/BASIC_EXAMPLES.md`](EXAMPLES/BASIC_EXAMPLES.md)
