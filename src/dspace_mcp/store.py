"""SQLite storage for OAuth clients, pending authorizations, grants and tokens.

A *grant* is one user's consent for one client. It holds the DSpace token the MCP
server uses on the user's behalf. Access and refresh tokens point to a grant;
revoking the grant kills them all. Tokens and codes are stored as SHA-256 hashes.
"""

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    info TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    params TEXT NOT NULL,
    created REAL NOT NULL,
    dspace_token TEXT,
    dspace_user TEXT
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    eperson_id TEXT NOT NULL,
    email TEXT,
    name TEXT,
    dspace_token TEXT NOT NULL,
    dspace_exp REAL NOT NULL,
    created REAL NOT NULL,
    last_used REAL,
    revoked REAL,
    revoke_reason TEXT
);
CREATE TABLE IF NOT EXISTS tokens (
    hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,              -- code | access | refresh
    grant_id TEXT NOT NULL REFERENCES grants(id),
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,
    resource TEXT,
    expires REAL NOT NULL,
    revoked REAL,
    extra TEXT                       -- authorization code: PKCE challenge, redirect URI
);
CREATE INDEX IF NOT EXISTS tokens_grant ON tokens(grant_id);
"""

PENDING_TTL = 600
CODE_TTL = 300


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


@dataclass
class Grant:
    id: str
    client_id: str
    eperson_id: str
    email: str | None
    name: str | None
    dspace_token: str
    dspace_exp: float
    created: float
    last_used: float | None
    revoked: float | None
    revoke_reason: str | None


@dataclass
class TokenRow:
    token: str
    kind: str
    grant_id: str
    client_id: str
    scopes: list[str]
    resource: str | None
    expires: float
    extra: dict[str, Any]


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def _one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def secret(self, name: str) -> bytes:
        """A random secret generated on first use and kept in the database."""
        row = self._one("SELECT value FROM meta WHERE key = ?", (name,))
        if row:
            return bytes.fromhex(row["value"])
        value = secrets.token_bytes(32)
        self._exec("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (name, value.hex()))
        return bytes.fromhex(self._one("SELECT value FROM meta WHERE key = ?", (name,))["value"])

    # --- Clients ------------------------------------------------------------

    def save_client(self, client_id: str, info: dict[str, Any]) -> None:
        self._exec(
            "INSERT OR REPLACE INTO clients (client_id, info, created) VALUES (?, ?, ?)",
            (client_id, json.dumps(info), time.time()),
        )

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT info FROM clients WHERE client_id = ?", (client_id,))
        return json.loads(row["info"]) if row else None

    # --- Pending authorization requests --------------------------------------

    def create_pending(self, client_id: str, params: dict[str, Any]) -> str:
        pid = new_token()
        self._exec(
            "INSERT INTO pending (id, client_id, params, created) VALUES (?, ?, ?, ?)",
            (pid, client_id, json.dumps(params), time.time()),
        )
        return pid

    def get_pending(self, pid: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM pending WHERE id = ?", (pid,))
        if not row or row["created"] + PENDING_TTL < time.time():
            return None
        return {
            "id": row["id"],
            "client_id": row["client_id"],
            "params": json.loads(row["params"]),
            "dspace_token": row["dspace_token"],
            "dspace_user": json.loads(row["dspace_user"]) if row["dspace_user"] else None,
        }

    def set_pending_login(self, pid: str, dspace_token: str, user: dict[str, Any]) -> None:
        self._exec(
            "UPDATE pending SET dspace_token = ?, dspace_user = ? WHERE id = ?",
            (dspace_token, json.dumps(user), pid),
        )

    def delete_pending(self, pid: str) -> None:
        self._exec("DELETE FROM pending WHERE id = ?", (pid,))

    # --- Grants -------------------------------------------------------------

    def create_grant(self, client_id: str, user: dict[str, Any], dspace_token: str, dspace_exp: float) -> str:
        gid = new_token()
        self._exec(
            "INSERT INTO grants (id, client_id, eperson_id, email, name, dspace_token, dspace_exp, created)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (gid, client_id, user["uuid"], user.get("email"), user.get("name"), dspace_token, dspace_exp, time.time()),
        )
        return gid

    def get_grant(self, gid: str) -> Grant | None:
        row = self._one("SELECT * FROM grants WHERE id = ?", (gid,))
        return Grant(**dict(row)) if row else None

    def update_dspace_token(self, gid: str, token: str, exp: float) -> None:
        self._exec("UPDATE grants SET dspace_token = ?, dspace_exp = ? WHERE id = ?", (token, exp, gid))

    def touch_grant(self, gid: str) -> None:
        self._exec("UPDATE grants SET last_used = ? WHERE id = ?", (time.time(), gid))

    def revoke_grant(self, gid: str, reason: str) -> None:
        now = time.time()
        self._exec(
            "UPDATE grants SET revoked = ?, revoke_reason = ?, dspace_token = '' WHERE id = ? AND revoked IS NULL",
            (now, reason, gid),
        )
        self._exec("UPDATE tokens SET revoked = ? WHERE grant_id = ? AND revoked IS NULL", (now, gid))

    def grants_to_renew(self, before: float) -> list[Grant]:
        """Active grants whose DSpace token expires before `before` and which still
        have a live access or refresh token (otherwise nobody can use them)."""
        now = time.time()
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM grants g WHERE revoked IS NULL AND dspace_exp < ? AND EXISTS ("
                " SELECT 1 FROM tokens t WHERE t.grant_id = g.id AND t.kind IN ('access', 'refresh')"
                " AND t.revoked IS NULL AND t.expires > ?)",
                (before, now),
            ).fetchall()
        return [Grant(**dict(r)) for r in rows]

    def expire_unused_grants(self) -> int:
        """Revoke grants without any live token (abandoned by their client)."""
        now = time.time()
        with self._lock:
            rows = self._db.execute(
                "SELECT id FROM grants g WHERE revoked IS NULL AND created < ? AND NOT EXISTS ("
                " SELECT 1 FROM tokens t WHERE t.grant_id = g.id AND t.revoked IS NULL AND t.expires > ?)",
                (now - CODE_TTL, now),
            ).fetchall()
        for r in rows:
            self.revoke_grant(r["id"], "no live tokens")
        self._exec("DELETE FROM pending WHERE created < ?", (now - PENDING_TTL,))
        self._exec("DELETE FROM tokens WHERE expires < ?", (now - 86400,))
        return len(rows)

    # --- Codes and tokens ---------------------------------------------------

    def issue(
        self,
        kind: str,
        grant_id: str,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        ttl: int,
        extra: dict[str, Any] | None = None,
    ) -> tuple[str, float]:
        token = new_token()
        expires = time.time() + ttl
        self._exec(
            "INSERT INTO tokens (hash, kind, grant_id, client_id, scopes, resource, expires, extra)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (token_hash(token), kind, grant_id, client_id, " ".join(scopes), resource, expires, json.dumps(extra or {})),
        )
        return token, expires

    def get_token(self, token: str, kind: str) -> TokenRow | None:
        """A live (not revoked, not expired) token of the given kind with an active grant."""
        row = self._one(
            "SELECT t.* FROM tokens t JOIN grants g ON g.id = t.grant_id"
            " WHERE t.hash = ? AND t.kind = ? AND t.revoked IS NULL AND g.revoked IS NULL",
            (token_hash(token), kind),
        )
        if not row or row["expires"] < time.time():
            return None
        return TokenRow(
            token=token,
            kind=row["kind"],
            grant_id=row["grant_id"],
            client_id=row["client_id"],
            scopes=row["scopes"].split() if row["scopes"] else [],
            resource=row["resource"],
            expires=row["expires"],
            extra=json.loads(row["extra"] or "{}"),
        )

    def revoke_token(self, token: str) -> bool:
        """Mark a single token revoked; True if it was live (for one-time codes)."""
        cur = self._exec(
            "UPDATE tokens SET revoked = ? WHERE hash = ? AND revoked IS NULL", (time.time(), token_hash(token))
        )
        return cur.rowcount == 1
