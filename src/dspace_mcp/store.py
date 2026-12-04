# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""SQLite storage for OAuth clients, pending authorizations, grants and tokens,
plus the state of write operations: confirmation tokens of previews, one-time
upload links and the audit log of every write.

A *grant* is one user's consent for one client. It holds the DSpace token the MCP
server uses on the user's behalf. Access and refresh tokens point to a grant;
revoking the grant kills them all. Tokens and codes are stored as SHA-256 hashes;
the DSpace tokens (which must be usable) are encrypted with a key kept outside the
database (crypto.py).
"""

import hashlib
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .crypto import KEY_FILE, DecryptionError, TokenCipher

logger = logging.getLogger(__name__)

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
-- A previewed write, waiting for the human's confirmation (single use).
CREATE TABLE IF NOT EXISTS confirmations (
    hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    expires REAL NOT NULL,
    used REAL
);
-- One-time upload links: the browser posts a file, a tool call picks it up.
CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY,
    hash TEXT NOT NULL UNIQUE,
    grant_id TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    path TEXT,
    name TEXT,
    mimetype TEXT,
    size INTEGER,
    uploaded REAL,
    consumed REAL
);
-- Every write made through the MCP server.
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    eperson_id TEXT,
    email TEXT,
    client_id TEXT,
    client_name TEXT,
    tool TEXT NOT NULL,
    item_uuid TEXT,
    handle TEXT,
    workspace_item TEXT,
    before TEXT,
    after TEXT,
    diff TEXT,
    result TEXT NOT NULL,            -- ok | error | conflict
    error TEXT,
    details TEXT
);
CREATE INDEX IF NOT EXISTS audit_item ON audit(item_uuid);
CREATE INDEX IF NOT EXISTS audit_user ON audit(eperson_id, ts);
"""

AUDIT_JSON_COLUMNS = ("before", "after", "diff", "details")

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
    def __init__(self, path: str, cipher: TokenCipher | None = None):
        """``cipher`` encrypts the stored DSpace tokens. Without one, the key file next to
        the database is used (created on first use) when a token is read or written;
        tools that never touch tokens (the history export) do not need a key."""
        self._path = path
        self._cipher = cipher
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    @property
    def cipher(self) -> TokenCipher:
        if self._cipher is None:
            if self._path == ":memory:":
                self._cipher = TokenCipher.ephemeral()
            else:
                key_file = os.path.join(os.path.dirname(os.path.abspath(self._path)), KEY_FILE)
                self._cipher = TokenCipher.from_config(None, None, key_file)
        return self._cipher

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

    def count_clients(self) -> int:
        return self._one("SELECT COUNT(*) AS n FROM clients")["n"]

    def cleanup_clients(self, unused_ttl: int, idle_ttl: int) -> int:
        """Delete registered clients that are of no use any more (registration is open to anyone):
        never used for a grant within `unused_ttl` seconds, or without an active grant and
        inactive for `idle_ttl` seconds. Also drops grants revoked longer than `idle_ttl` ago.
        Returns the number of clients deleted."""
        now = time.time()
        with self._lock:
            unused = self._db.execute(
                "DELETE FROM clients WHERE created < ? AND NOT EXISTS ("
                " SELECT 1 FROM grants g WHERE g.client_id = clients.client_id)",
                (now - unused_ttl,),
            ).rowcount
            idle = self._db.execute(
                "DELETE FROM clients WHERE created < ? AND NOT EXISTS ("
                " SELECT 1 FROM grants g WHERE g.client_id = clients.client_id AND (g.revoked IS NULL"
                " OR max(g.created, coalesce(g.last_used, 0), g.revoked) > ?))",
                (now - idle_ttl, now - idle_ttl),
            ).rowcount
            self._db.execute(
                "DELETE FROM grants WHERE revoked IS NOT NULL AND revoked < ? AND NOT EXISTS ("
                " SELECT 1 FROM tokens t WHERE t.grant_id = grants.id)",
                (now - idle_ttl,),
            )
        return unused + idle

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
        try:
            dspace_token = self.cipher.decrypt(row["dspace_token"])
        except DecryptionError:
            logger.warning("Dropping pending authorization %s: its DSpace token cannot be decrypted", pid[:8])
            self.delete_pending(pid)
            return None
        return {
            "id": row["id"],
            "client_id": row["client_id"],
            "params": json.loads(row["params"]),
            "dspace_token": dspace_token,
            "dspace_user": json.loads(row["dspace_user"]) if row["dspace_user"] else None,
        }

    def set_pending_login(self, pid: str, dspace_token: str, user: dict[str, Any]) -> None:
        self._exec(
            "UPDATE pending SET dspace_token = ?, dspace_user = ? WHERE id = ?",
            (self.cipher.encrypt(dspace_token), json.dumps(user), pid),
        )

    def delete_pending(self, pid: str) -> None:
        self._exec("DELETE FROM pending WHERE id = ?", (pid,))

    # --- Grants -------------------------------------------------------------

    def create_grant(self, client_id: str, user: dict[str, Any], dspace_token: str, dspace_exp: float) -> str:
        gid = new_token()
        self._exec(
            "INSERT INTO grants (id, client_id, eperson_id, email, name, dspace_token, dspace_exp, created)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (gid, client_id, user["uuid"], user.get("email"), user.get("name"), self.cipher.encrypt(dspace_token),
             dspace_exp, time.time()),
        )
        return gid

    def get_grant(self, gid: str) -> Grant | None:
        row = self._one("SELECT * FROM grants WHERE id = ?", (gid,))
        return self._grant(row) if row else None

    def _grant(self, row: sqlite3.Row) -> Grant:
        data = dict(row)
        try:
            data["dspace_token"] = self.cipher.decrypt(data["dspace_token"]) or ""
        except DecryptionError:
            reason = "stored DSpace token cannot be decrypted (MCP_SECRET_KEY changed?)"
            logger.warning("Revoking grant %s: %s", data["id"][:8], reason)
            self.revoke_grant(data["id"], reason)
            data.update(dspace_token="", revoked=data["revoked"] or time.time(),
                        revoke_reason=data["revoke_reason"] or reason)
        return Grant(**data)

    def update_dspace_token(self, gid: str, token: str, exp: float) -> None:
        self._exec("UPDATE grants SET dspace_token = ?, dspace_exp = ? WHERE id = ?",
                   (self.cipher.encrypt(token), exp, gid))

    def migrate_tokens(self) -> dict[str, int]:
        """Encrypt DSpace tokens stored in plaintext (databases from before encryption) and
        re-encrypt those under a previous key. Values that no key can decrypt are dropped:
        their grant is revoked (the user authorizes the client again)."""
        counts = {"encrypted": 0, "revoked": 0}
        with self._lock:
            grants = self._db.execute(
                "SELECT id, dspace_token FROM grants WHERE dspace_token != ''").fetchall()
            pending = self._db.execute(
                "SELECT id, dspace_token FROM pending WHERE dspace_token IS NOT NULL AND dspace_token != ''"
            ).fetchall()
        for table, rows in (("grants", grants), ("pending", pending)):
            for row in rows:
                if not self.cipher.needs_rewrite(row["dspace_token"]):
                    continue
                try:
                    plain = self.cipher.decrypt(row["dspace_token"])
                except DecryptionError:
                    if table == "grants":
                        self.revoke_grant(row["id"], "stored DSpace token cannot be decrypted (MCP_SECRET_KEY changed?)")
                    else:
                        self.delete_pending(row["id"])
                    counts["revoked"] += 1
                    continue
                self._exec(f"UPDATE {table} SET dspace_token = ? WHERE id = ?",
                           (self.cipher.encrypt(plain), row["id"]))
                counts["encrypted"] += 1
        return counts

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
        return [self._grant(r) for r in rows]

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

    # --- Confirmation tokens of previews ---------------------------------------

    def create_confirmation(self, grant_id: str, kind: str, payload: dict[str, Any], ttl: int) -> tuple[str, float]:
        token = new_token()
        expires = time.time() + ttl
        self._exec(
            "INSERT INTO confirmations (hash, grant_id, kind, payload, expires) VALUES (?, ?, ?, ?, ?)",
            (token_hash(token), grant_id, kind, json.dumps(payload), expires),
        )
        self._exec("DELETE FROM confirmations WHERE expires < ?", (time.time() - 86400,))
        return token, expires

    def use_confirmation(self, token: str, grant_id: str, kind: str) -> dict[str, Any]:
        """Payload of a live confirmation token, marked used. Raises LookupError with the reason."""
        h = token_hash(token.strip())
        row = self._one("SELECT * FROM confirmations WHERE hash = ?", (h,))
        if row is None or row["grant_id"] != grant_id or row["kind"] != kind:
            raise LookupError("unknown confirmation token (it belongs to another preview type or connection)")
        if row["used"]:
            raise LookupError("this confirmation token was already used")
        if row["expires"] < time.time():
            raise LookupError("this confirmation token has expired; make a new preview")
        cur = self._exec("UPDATE confirmations SET used = ? WHERE hash = ? AND used IS NULL", (time.time(), h))
        if cur.rowcount != 1:
            raise LookupError("this confirmation token was already used")
        return json.loads(row["payload"])

    # --- Upload links -----------------------------------------------------------

    def create_upload(self, grant_id: str, ttl: int) -> tuple[str, str, float]:
        """(upload id for the tools, secret token for the URL, expiry)."""
        upload_id = "up-" + secrets.token_hex(6)
        token = new_token()
        now = time.time()
        self._exec(
            "INSERT INTO uploads (id, hash, grant_id, created, expires) VALUES (?, ?, ?, ?, ?)",
            (upload_id, token_hash(token), grant_id, now, now + ttl),
        )
        return upload_id, token, now + ttl

    def get_upload_by_token(self, token: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM uploads WHERE hash = ?", (token_hash(token),))
        return dict(row) if row else None

    def get_upload(self, upload_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM uploads WHERE id = ?", (upload_id.strip(),))
        return dict(row) if row else None

    def set_upload_file(self, upload_id: str, path: str, name: str, mimetype: str, size: int) -> None:
        self._exec(
            "UPDATE uploads SET path = ?, name = ?, mimetype = ?, size = ?, uploaded = ? WHERE id = ?",
            (path, name, mimetype, size, time.time(), upload_id),
        )

    def consume_upload(self, upload_id: str) -> bool:
        cur = self._exec("UPDATE uploads SET consumed = ? WHERE id = ? AND consumed IS NULL", (time.time(), upload_id))
        return cur.rowcount == 1

    def expired_uploads(self) -> list[dict[str, Any]]:
        """Uploads past their expiry (or consumed) that still have a file on disk."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM uploads WHERE path IS NOT NULL AND (expires < ? OR consumed IS NOT NULL)", (time.time(),)
            ).fetchall()
        return [dict(r) for r in rows]

    def clear_upload_path(self, upload_id: str) -> None:
        self._exec("UPDATE uploads SET path = NULL WHERE id = ?", (upload_id,))

    # --- Audit log ----------------------------------------------------------------

    def audit(self, **entry: Any) -> int:
        entry.setdefault("ts", time.time())
        for key in AUDIT_JSON_COLUMNS:
            if entry.get(key) is not None:
                entry[key] = json.dumps(entry[key], ensure_ascii=False)
        cols = ", ".join(entry)
        marks = ", ".join("?" for _ in entry)
        cur = self._exec(f"INSERT INTO audit ({cols}) VALUES ({marks})", tuple(entry.values()))
        return cur.lastrowid

    def history(
        self,
        item_uuid: str | None = None,
        eperson_id: str | None = None,
        since: float | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        where, args = [], []
        if item_uuid:
            where.append("item_uuid = ?")
            args.append(item_uuid)
        if eperson_id:
            where.append("eperson_id = ?")
            args.append(eperson_id)
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        sql = "SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        with self._lock:
            rows = self._db.execute(sql, (*args, limit, offset)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for key in AUDIT_JSON_COLUMNS:
                if d.get(key):
                    d[key] = json.loads(d[key])
            out.append(d)
        return out
