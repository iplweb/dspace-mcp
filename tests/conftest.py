import base64
import json
import time

import pytest

from dspace_mcp.config import Settings


def make_jwt(exp: float, eid: str = "9cbeb54e-4750-463d-98a6-78754483ee59") -> str:
    def b64(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    return f"{b64({'alg': 'HS256'})}.{b64({'eid': eid, 'exp': int(exp)})}.sig"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        dspace_public_url="https://repo.example.org",
        dspace_rest_url="http://backend:8080/server",
        mcp_public_url="https://repo.example.org/mcp",
        db_path=str(tmp_path / "mcp.sqlite3"),
    )


@pytest.fixture
def now() -> float:
    return time.time()
