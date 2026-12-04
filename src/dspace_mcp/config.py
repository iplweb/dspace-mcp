"""Settings, read from the environment."""

import os
from dataclasses import dataclass
from urllib.parse import urlparse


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
    # Allow fetching file URLs on private/loopback addresses (tests only; SSRF otherwise).
    fetch_allow_private: bool = False

    @property
    def upload_dir(self) -> str:
        return os.path.join(os.path.dirname(os.path.abspath(self.db_path)), "uploads")

    @property
    def path_prefix(self) -> str:
        """Path of the MCP endpoint, e.g. "/mcp"; the other routes live below it."""
        return urlparse(self.mcp_public_url).path.rstrip("/")

    @property
    def secure_cookies(self) -> bool:
        return self.mcp_public_url.startswith("https://")

    @classmethod
    def from_env(cls) -> "Settings":
        public = os.environ.get("DSPACE_PUBLIC_URL", "").strip().rstrip("/")
        if not public:
            raise SystemExit("DSPACE_PUBLIC_URL is not set")
        mcp_url = os.environ.get("MCP_PUBLIC_URL", "").strip().rstrip("/") or f"{public}/mcp"
        if not urlparse(mcp_url).path.strip("/"):
            raise SystemExit("MCP_PUBLIC_URL must have a path, e.g. https://host/mcp")
        return cls(
            dspace_public_url=public,
            dspace_rest_url=os.environ.get("DSPACE_REST_URL", "http://backend:8080/server").rstrip("/"),
            mcp_public_url=mcp_url,
            db_path=os.environ.get("MCP_DB_PATH", "/data/mcp.sqlite3"),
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
            fetch_allow_private=_bool("MCP_FETCH_ALLOW_PRIVATE", False),
        )
