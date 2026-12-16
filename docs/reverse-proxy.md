# Reverse proxy configuration

The MCP server must be served **on the same host name as DSpace** (or another
host of your choice) under a path, normally `/mcp`. The proxy has to route:

| Path | Why |
|------|-----|
| `/mcp` | the MCP endpoint (Streamable HTTP) |
| `/mcp/*` | OAuth endpoints (`/mcp/authorize`, `/mcp/token`, `/mcp/register`, `/mcp/revoke`), login, consent and upload pages, `/mcp/healthz`, and the anonymous endpoint `/mcp/public` (`MCP_PUBLIC=true`) |
| `/.well-known/oauth-protected-resource/mcp` | RFC 9728 protected resource metadata (clients start here) |
| `/.well-known/oauth-authorization-server/mcp` | RFC 8414 authorization server metadata for the issuer `https://host/mcp` |

Optionally also the bare `/.well-known/oauth-authorization-server` (some
clients look only at the root) — only if nothing else on that host serves it.

Paths are passed **unchanged** (no prefix stripping): the server knows its own
prefix from `MCP_PUBLIC_URL`. Responses must not be buffered (Streamable HTTP
may stream), and uploads go up to `MCP_MAX_FILE_MB` (100 MB by default).

**Client address.** The fallback login form is rate limited per client address,
taken from `X-Forwarded-For` of a trusted proxy (`MCP_FORWARDED_ALLOW_IPS`).
With the default `*` every sender is trusted and the *leftmost* entry is used,
so the proxy must *overwrite* the header with the real client address (Caddy
does this by default; for nginx see below) and the container port must be
reachable only from the proxy. With `MCP_FORWARDED_ALLOW_IPS` set to the
proxy's address or network (e.g. `172.18.0.0/16`), the rightmost untrusted
entry is used and a proxy that appends is fine too.

**Cookie login.** If the user is already logged in to the DSpace UI, the
consent page recognises them from the UI's `dsAuthInfo` cookie. Browsers send
that cookie only to the same host, so this works only when `/mcp` is on the
same host name as the DSpace UI. On another host the user logs in with the
e-mail/password form instead (checked by DSpace; not available for Shibboleth,
ORCID or other external logins).

## Caddy

Inside the site block of the DSpace host, before the catch-all `handle` for the UI:

```caddyfile
repository.example.org {
	@mcp path /mcp /mcp/* /.well-known/oauth-protected-resource/mcp /.well-known/oauth-authorization-server/mcp /.well-known/oauth-authorization-server
	handle @mcp {
		reverse_proxy mcp:8000 {   # or 127.0.0.1:8000
			flush_interval -1
		}
	}

	# ... existing DSpace routes (/server -> backend, everything else -> UI)
}
```

Caddy sets `X-Forwarded-For` to the real client address and ignores the
header from untrusted clients by default. Caddy has no request body limit by
default.

## nginx

```nginx
# In the server { } block of the DSpace host (TLS settings omitted).

location ~ ^/(mcp(/.*)?|\.well-known/oauth-protected-resource/mcp|\.well-known/oauth-authorization-server(/mcp)?)$ {
    proxy_pass http://127.0.0.1:8000;          # no URI part: the path is passed unchanged
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, do not append
    proxy_set_header Connection "";
    proxy_buffering off;                       # Streamable HTTP
    proxy_request_buffering off;
    proxy_read_timeout 300s;
    client_max_body_size 110m;                 # >= MCP_MAX_FILE_MB, and >= MCP_MAX_BASE64_MB * 4/3 + 1 MB
}
```

## Apache httpd (untested sketch)

```apache
ProxyPreserveHost On
ProxyPassMatch "^/(mcp(/.*)?|\.well-known/oauth-protected-resource/mcp|\.well-known/oauth-authorization-server(/mcp)?)$" "http://127.0.0.1:8000/$1" flushpackets=on
RequestHeader set X-Forwarded-Proto "https"
```

Apache's `mod_proxy` appends to `X-Forwarded-For`: set `MCP_FORWARDED_ALLOW_IPS`
to the proxy's address, otherwise the rate limit sees a client-supplied value.
Raise `LimitRequestBody` if it is set lower than the upload limit.

## Checking

```sh
curl -s https://repository.example.org/.well-known/oauth-protected-resource/mcp
curl -s https://repository.example.org/.well-known/oauth-authorization-server/mcp
curl -s https://repository.example.org/mcp/healthz
curl -si -X POST https://repository.example.org/mcp | head -1    # HTTP 401 with WWW-Authenticate
```
