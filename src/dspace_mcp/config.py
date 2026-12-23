# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Settings, read from the environment."""

import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .ratelimit import parse_rate


def _int(name: str, default: int) -> int:
    value = os.environ.get(name, "").strip()
    return int(value) if value else default


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    # Public address of the DSpace UI (login page, links in tool results).
    dspace_public_url: str
    # REST API as reachable from this service (inside the compose network).
    dspace_rest_url: str
    # Public URL of the MCP endpoint; also the OAuth issuer and resource identifier.
    mcp_public_url: str
    db_path: str
    # dspace-plain-frontend's session token endpoint inside the network; None: only the
    # Angular UI's login is recognised.
    plain_session_token_url: str | None = None
    host: str = "0.0.0.0"
    port: int = 8000
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 86400
    # Hard limit for a grant (the stored DSpace session), whatever the refreshes.
    grant_max_age: int = 90 * 86400
    # Renew the DSpace token when it has less than this many seconds left.
    dspace_renew_margin: int = 600
    # How often the background task looks for DSpace tokens to renew.
    renew_interval: int = 120
    # Files for new submissions: base64 in a tool argument (goes through the model,
    # so keep it small), and fetched from a URL or uploaded through a one-time link.
    max_base64_bytes: int = 10 * 1024 * 1024
    max_file_bytes: int = 100 * 1024 * 1024
    upload_link_ttl: int = 1800
    # A preview's confirmation token is valid this long.
    confirm_ttl: int = 900
    # Add "Edited via MCP by ..." to dc.description.provenance on applied edits.
    provenance: bool = True
    # Language of the browser pages when neither ?lang=, the cookie nor Accept-Language decide: en or pl.
    default_language: str = "en"
    # Name of the repository shown to AI clients and on the pages; unset: DSpace's site name.
    server_title: str | None = None
    # Allow fetching file URLs on private/loopback addresses (tests only; SSRF otherwise).
    fetch_allow_private: bool = False
    # Key for the DSpace tokens stored in SQLite (crypto.py); unset: a key file in the data directory.
    secret_key: str | None = field(default=None, repr=False)
    secret_key_previous: str | None = field(default=None, repr=False)
    # Proxies whose X-Forwarded-For / X-Forwarded-Proto are trusted (uvicorn's forwarded_allow_ips):
    # "*", or comma-separated addresses/networks of the reverse proxy.
    forwarded_allow_ips: str = "*"
    # Fallback login form: failed attempts allowed per client address and per e-mail within
    # login_window seconds; past that the address / e-mail is locked out for login_lockout
    # seconds, doubled with each further lockout (up to login_lockout_max).
    login_max_failures_ip: int = 20
    login_max_failures_email: int = 5
    login_window: int = 900
    login_lockout: int = 300
    login_lockout_max: int = 86400
    # Requests per client address to the OAuth endpoints: (count, window seconds); count 0 = off.
    # /register and /token are called by the client's backend: for hosted clients (Claude.ai)
    # many users share its addresses, so these limits are generous.
    rate_register: tuple[int, int] = (60, 3600)
    rate_authorize: tuple[int, int] = (60, 600)
    rate_token: tuple[int, int] = (600, 600)
    # Registered OAuth clients (dynamic registration is open to anyone): at most this many;
    # clients never used for a grant are removed after client_unused_ttl seconds, clients
    # without an active grant after client_idle_ttl seconds of inactivity.
    max_clients: int = 10000
    client_unused_ttl: int = 86400
    client_idle_ttl: int = 30 * 86400
    # Public mode: an anonymous, read-only MCP endpoint at <MCP_PUBLIC_URL>/public, which calls
    # DSpace without a token (sees what DSpace shows to Anonymous). Off unless enabled.
    public: bool = False
    # Requests to the public endpoint (count, window seconds), per client address and in total;
    # count 0 = off. Hosted clients (Claude.ai) send many users' calls from few addresses.
    rate_public: tuple[int, int] = (300, 600)
    rate_public_total: tuple[int, int] = (3000, 600)

    @property
    def upload_dir(self) -> str:
        return os.path.join(os.path.dirname(os.path.abspath(self.db_path)), "uploads")

    @property
    def key_file(self) -> str:
        return os.path.join(os.path.dirname(os.path.abspath(self.db_path)), "secret.key")

    @property
    def path_prefix(self) -> str:
        """Path of the MCP endpoint, e.g. "/mcp"; the other routes live below it."""
        return urlparse(self.mcp_public_url).path.rstrip("/")

    @property
    def public_path(self) -> str:
        """Path of the anonymous read-only endpoint (public mode)."""
        return self.path_prefix + "/public"

    @property
    def public_url(self) -> str:
        return self.mcp_public_url.rstrip("/") + "/public"

    @property
    def secure_cookies(self) -> bool:
        return self.mcp_public_url.startswith("https://")

    @classmethod
    def from_env(cls) -> "Settings":
        public = os.environ.get("DSPACE_PUBLIC_URL", "").strip().rstrip("/")
        if not public:
            raise SystemExit("DSPACE_PUBLIC_URL is not set")
        rest_url = os.environ.get("DSPACE_REST_URL", "").strip().rstrip("/")
        if not rest_url:
            raise SystemExit("DSPACE_REST_URL is not set (the DSpace REST API as reachable from this service, "
                             "e.g. http://backend:8080/server)")
        try:
            rates = {name: parse_rate(os.environ.get(f"MCP_RATE_{name.upper()}"), default)
                     for name, default in (("register", (60, 3600)), ("authorize", (60, 600)), ("token", (600, 600)),
                                           ("public", (300, 600)), ("public_total", (3000, 600)))}
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        mcp_url = os.environ.get("MCP_PUBLIC_URL", "").strip().rstrip("/") or f"{public}/mcp"
        if not urlparse(mcp_url).path.strip("/"):
            raise SystemExit("MCP_PUBLIC_URL must have a path, e.g. https://host/mcp")
        return cls(
            dspace_public_url=public,
            dspace_rest_url=rest_url,
            mcp_public_url=mcp_url,
            db_path=os.environ.get("MCP_DB_PATH", "/data/mcp.sqlite3"),
            plain_session_token_url=os.environ.get("PLAIN_SESSION_TOKEN_URL", "").strip() or None,
            host=os.environ.get("MCP_HOST", "0.0.0.0"),
            port=_int("MCP_PORT", 8000),
            access_token_ttl=_int("MCP_ACCESS_TOKEN_TTL", 3600),
            refresh_token_ttl=_int("MCP_REFRESH_TOKEN_TTL", 30 * 86400),
            grant_max_age=_int("MCP_GRANT_MAX_AGE", 90 * 86400),
            max_base64_bytes=_int("MCP_MAX_BASE64_MB", 10) * 1024 * 1024,
            max_file_bytes=_int("MCP_MAX_FILE_MB", 100) * 1024 * 1024,
            upload_link_ttl=_int("MCP_UPLOAD_LINK_TTL", 1800),
            confirm_ttl=_int("MCP_CONFIRM_TTL", 900),
            provenance=_bool("MCP_PROVENANCE", True),
            default_language=os.environ.get("MCP_DEFAULT_LANGUAGE", "en").strip().lower() or "en",
            server_title=os.environ.get("MCP_SERVER_TITLE", "").strip() or None,
            fetch_allow_private=_bool("MCP_FETCH_ALLOW_PRIVATE", False),
            secret_key=os.environ.get("MCP_SECRET_KEY") or None,
            secret_key_previous=os.environ.get("MCP_SECRET_KEY_PREVIOUS") or None,
            forwarded_allow_ips=os.environ.get("MCP_FORWARDED_ALLOW_IPS", "*").strip() or "*",
            login_max_failures_ip=_int("MCP_LOGIN_MAX_FAILURES_PER_IP", 20),
            login_max_failures_email=_int("MCP_LOGIN_MAX_FAILURES_PER_EMAIL", 5),
            login_window=_int("MCP_LOGIN_WINDOW", 900),
            login_lockout=_int("MCP_LOGIN_LOCKOUT", 300),
            login_lockout_max=_int("MCP_LOGIN_LOCKOUT_MAX", 86400),
            rate_register=rates["register"],
            rate_authorize=rates["authorize"],
            rate_token=rates["token"],
            max_clients=_int("MCP_MAX_CLIENTS", 10000),
            public=_bool("MCP_PUBLIC", False),
            rate_public=rates["public"],
            rate_public_total=rates["public_total"],
            client_unused_ttl=_int("MCP_CLIENT_UNUSED_TTL", 86400),
            client_idle_ttl=_int("MCP_CLIENT_IDLE_DAYS", 30) * 86400,
        )
