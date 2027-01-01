# TLS for the centralized MCP service

The FastMCP Streamable HTTP server is **HTTP only** (TLS is not configured at the application layer). Production HTTPS should use **TLS termination in front** of the app container.

## Host certificate layout (this deployment)

Wildcard (or site) PEM files live on the host at:

**`/opt/certs/wild/`**

Use **read-only** mounts into the TLS container (see `opnsense-mcp-caddy.container.example`). Typical filenames (adjust to match your PKI):

| File | Role |
|------|------|
| `fullchain.pem` | Server certificate + intermediates |
| `privkey.pem` | Private key |

If your files use different names, update the `tls` directive in `caddyfile.example` or add symlinks on the host.

## DNS

Create a **DNS A** (or **AAAA**) record so clients resolve the MCP host to the pod:

| Name | Type | Value |
|------|------|--------|
| **`mcp.example.com`** | A (or AAAA) | Pod / macvlan IP (e.g. `172.20.10.3`) |

The default **`deploy/caddyfile.example`** uses that hostname in the site block. Your certificate must include **`mcp.example.com`** or a **wildcard** `*.example.com` that covers it.

MCP clients use **`https://mcp.example.com/mcp`** (after TLS trust is satisfied).

## Recommended stack

1. **`opnsense-mcp-app.container`** — FastMCP serving Streamable HTTP (`python3 main.py --transport streamable-http --host 0.0.0.0 --port 8765`), listens on **8765** inside the pod (reachable from Caddy on the pod network; no host **`PublishPort`** in the default pod quadlet). MCP endpoint is `/mcp`.
2. **`opnsense-mcp-caddy.container`** — **Caddy** in the same pod as the app, TLS on **443**, reverse proxy to `http://127.0.0.1:8765`. Mount `/opt/certs/wild` read-only and keep **`$INSTALL_ROOT/Caddyfile`** (default **`/opt/containerdata/opnsense-mcp/Caddyfile`**) on the host, mounted into the container as `/etc/caddy/Caddyfile`.

The default **`deploy/caddyfile.example`** (copied on first install) uses **manual TLS** only (`tls` with PEM paths) — **no automatic Let’s Encrypt**. The site name **`mcp.example.com`** matches the intended DNS record; change it if you use another FQDN.

Clients use **`https://mcp.example.com/mcp`** (or your edited hostname), with trust depending on your cert (wildcard/SAN).


## Operations

- Renew or replace PEMs under `/opt/certs/wild` and reload Caddy (`systemctl reload …` for the Caddy unit) when certificates rotate.
- Keep firewall rules so **only** 443 (and SSH/admin as needed) face untrusted networks from the pod’s IP; avoid exposing **8765** outside the pod unless you intentionally want plain HTTP.

## Alternatives

Any reverse proxy (nginx, Traefik, HAProxy) with TLS and `proxy_pass` to `http://127.0.0.1:8765` is equivalent; Caddy is documented here as a minimal two-file example.

## Connection to the firewall

The server verifies the firewall's certificate on every request. There is no way to turn that off, because each request carries an API key that controls the firewall.

- **`OPNSENSE_FIREWALL_HOST`** must be a name that the certificate covers. An IP address fails unless the certificate lists that address.
- **`OPNSENSE_CA_BUNDLE`** is for a private CA or a self-signed certificate: a PEM file with the CA certificate (or the self-signed certificate itself), mounted into the container. It replaces the public CAs. The server refuses to start when the file is missing, unreadable or holds no certificate.
- Without a bundle the public CAs from Python's `certifi` package apply, not those of the operating system. `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` have no effect. The firewall must send its full certificate chain.
- Redirects are not followed, so the key never goes to another address.

### Upgrading from 1.4.1 or older

Those versions did not verify by default. Before the upgrade, run this where the server runs, with its environment. It trusts the same CAs as the new version and sends no key:

```bash
podman exec opnsense-mcp-app python3 -c '
import os, requests
url = "https://" + os.environ["OPNSENSE_FIREWALL_HOST"] + "/api/core/firmware/status"
ca = os.getenv("OPNSENSE_CA_BUNDLE") or requests.certs.where()
print(requests.get(url, verify=ca, allow_redirects=False, timeout=10).status_code)'
```

Any HTTP status means the certificate was accepted; `302` (to the login page) and `401` are the usual answers to a request without a key. Only an `SSLError` means it was refused, and it names the problem. OPNsense's own self-signed certificate often does not name the host you use. In that case issue one under **System > Trust > Certificates** with the right name and select it under **System > Settings > Administration**.

`OPNSENSE_SSL_VERIFY` is ignored. A value such as `false` gives one warning at startup; remove the line.
