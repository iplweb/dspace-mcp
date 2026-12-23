# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.5.0] – 2026-12-23

### Added
- Two-factor login of dspace-iplweb: after the password the login form asks for a code
  of the authenticator app, a recovery code or a security key. Security keys need `/mcp`
  on the address of the DSpace UI. Before, such accounts were told that the password was
  wrong.
- Users logged in to dspace-plain-frontend are recognised on the consent page, however
  they logged in (OIDC, SAML, two-factor login, ...): `PLAIN_SESSION_TOKEN_URL`, unset by
  default. Needs plain with `SESSION_TOKEN_HANDOVER=1`.

## [0.4.0] – 2026-12-17

### Added
- Public mode (`MCP_PUBLIC=true`, off by default): an anonymous, read-only MCP endpoint
  at `<MCP_PUBLIC_URL>/public`, for clients connecting without a DSpace account. It
  offers `search`, `get_item`, `browse` and `get_full_text`, calls DSpace without a
  token (DSpace's policies for Anonymous decide what is visible) and reports
  restricted objects as not public. Rate limited per client address and in total
  (`MCP_RATE_PUBLIC`, default `300/600`; `MCP_RATE_PUBLIC_TOTAL`, default `3000/600`).
  The logged-in endpoint `/mcp` and its OAuth flow are unchanged. `/healthz` reports
  whether public mode is on.
- `scripts/e2e_public.py`: end-to-end check of the public endpoint.

### Changed
- `get_full_text` gives the text extracted from a file only if the caller may download
  that file (DSpace's `canDownload` feature). Before, a file restricted after
  `filter-media` had run still showed through its extracted text, whose policies DSpace
  had copied from the file when it was still open. A TEXT file without a matching file
  in the ORIGINAL bundle is no longer given either.

## [0.3.0] – 2026-12-14

### Added
- The server presents itself with the repository's name instead of the generic
  "DSpace repository": in `serverInfo.title` (MCP `initialize`), as `resource_name` in
  the OAuth protected resource metadata, and in the title and header of the consent,
  login and upload pages. Several repositories connected to one AI client can now be
  told apart. The name is read anonymously from DSpace (`GET /api/core/sites`: the
  Site's `dc.title` in the page language if present, else `dspace.name`), at startup
  and then hourly; "DSpace repository" while DSpace cannot be reached (logged as a
  warning, retried every minute). `MCP_SERVER_TITLE` sets it explicitly.
  The server's technical name (`serverInfo.name`, `dspace`) is unchanged; the OAuth
  authorization server metadata (RFC 8414) has no name field and is unchanged too.

## [0.2.0] – 2026-12-05

First release as a standalone project (previously part of a DSpace Docker stack).

### Added
- Write tools, always preview first: `preview_metadata_edit` → `apply_metadata_edit`
  (up to 100 items, conflict detection), `list_submission_collections`,
  `describe_submission_form`, `create_upload_link`, `prepare_submission` →
  `submit_submission`. Files as base64, from a public URL (SSRF guard) or through a
  one-time browser upload link. No deletion.
- OAuth scopes `dspace.read` / `dspace.write`; the consent page offers *read only*
  (default) or *read and write*.
- Audit log of every write in SQLite, `get_history` tool, `dspace-mcp-history` export
  (JSON lines / CSV); optional `dc.description.provenance` note on edits.
- Consent, login and upload pages in English and Polish (`MCP_DEFAULT_LANGUAGE`).
- DSpace tokens stored encrypted (`MCP_SECRET_KEY`, key rotation with
  `MCP_SECRET_KEY_PREVIOUS`); plaintext rows from 0.1 are encrypted at startup.
- Rate limiting of the fallback login form per client address and per e-mail
  (`MCP_LOGIN_*`).
- `MCP_FORWARDED_ALLOW_IPS` to choose the trusted reverse proxies.
- Per-address rate limits on the OAuth endpoints `/register`, `/authorize` and `/token`
  (`MCP_RATE_REGISTER`, `MCP_RATE_AUTHORIZE`, `MCP_RATE_TOKEN`; HTTP 429 with `Retry-After`).
- Cap on registered OAuth clients (`MCP_MAX_CLIENTS`, HTTP 503 when full) and periodic
  removal of unused (`MCP_CLIENT_UNUSED_TTL`) and long-idle (`MCP_CLIENT_IDLE_DAYS`)
  client registrations, plus grants revoked long ago.
- Standalone Docker image `ghcr.io/iplweb/dspace-mcp` (amd64, arm64), example
  compose file, reverse proxy snippets for Caddy and nginx.

### Changed
- `DSPACE_REST_URL` is required.
- Pages default to English when the browser prefers neither English nor Polish
  (was Polish).
- Python distribution renamed to `iplweb-dspace-mcp` (the import package is still
  `dspace_mcp`).
- License: BSD-3-Clause.

### Security
- The CSRF key of the consent and login pages is derived from `MCP_SECRET_KEY` when it
  is set (otherwise a random key in the database, as before).
- One-time upload tokens are redacted from the access log.
- The upload page refuses bodies without `Content-Length`.

## [0.1.0]

- Read-only MCP server: `search`, `get_item`, `browse`, `get_full_text`, `whoami`.
- OAuth 2.1 authorization server (metadata, dynamic client registration, PKCE,
  refresh, revocation); login through the DSpace UI cookie or an e-mail/password
  form; DSpace tokens renewed before expiry.
