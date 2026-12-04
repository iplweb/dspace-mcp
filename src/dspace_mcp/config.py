"""Settings, read from the environment."""

import os
from dataclasses import dataclass
from urllib.parse import urlparse


def _int(name: str, default: int) -> int:
    value = os.environ.get(name, "").strip()
    return int(value) if value else default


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
        )
