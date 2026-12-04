import os
import sqlite3
import stat

import pytest

from dspace_mcp.crypto import PREFIX, DecryptionError, TokenCipher, load_key_file
from dspace_mcp.store import Store

USER = {"uuid": "u1", "email": "a@b.c", "name": "A"}
SECRET = "correct horse battery staple 1234"


def raw(db_path: str, sql: str) -> list[tuple]:
    with sqlite3.connect(db_path) as db:
        return db.execute(sql).fetchall()


def test_roundtrip_and_prefix():
    c = TokenCipher(SECRET)
    enc = c.encrypt("eyJ.jwt.sig")
    assert enc.startswith(PREFIX) and "eyJ.jwt.sig" not in enc
    assert c.decrypt(enc) == "eyJ.jwt.sig"
    assert c.encrypt("") == "" and c.decrypt("") == "" and c.decrypt(None) is None
    assert c.decrypt("plain") == "plain"  # legacy plaintext passes through


def test_short_secret_rejected():
    with pytest.raises(ValueError):
        TokenCipher("short")


def test_wrong_key_fails():
    enc = TokenCipher(SECRET).encrypt("t")
    with pytest.raises(DecryptionError):
        TokenCipher("another secret of enough length").decrypt(enc)


def test_previous_key_reads_and_needs_rewrite():
    old = TokenCipher("the old secret, long enough")
    new = TokenCipher("the new secret, long enough", ["the old secret, long enough"])
    enc = old.encrypt("t")
    assert new.decrypt(enc) == "t"
    assert new.needs_rewrite(enc) and new.needs_rewrite("plain")
    assert not new.needs_rewrite(new.encrypt("t")) and not new.needs_rewrite("")


def test_key_file_generated_once(tmp_path):
    path = tmp_path / "data" / "secret.key"
    first = load_key_file(path)
    assert len(first) >= 32
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_key_file(path) == first


def test_tokens_encrypted_at_rest(settings):
    store = Store(settings.db_path, TokenCipher(SECRET))
    gid = store.create_grant("c1", USER, "jwt-secret-value", 2e9)
    store.update_dspace_token(gid, "jwt-renewed-value", 2e9)
    pid = store.create_pending("c1", {"redirect_uri": "http://localhost/cb"})
    store.set_pending_login(pid, "jwt-pending-value", USER)
    dump = repr(raw(settings.db_path, "SELECT * FROM grants")) + repr(raw(settings.db_path, "SELECT * FROM pending"))
    assert "jwt-" not in dump and PREFIX in dump
    assert store.get_grant(gid).dspace_token == "jwt-renewed-value"
    assert store.get_pending(pid)["dspace_token"] == "jwt-pending-value"


def test_store_without_cipher_uses_key_file(settings):
    a = Store(settings.db_path)
    gid = a.create_grant("c1", USER, "jwt", 2e9)
    assert os.path.exists(settings.key_file)
    # Another process opening the same database (same key file) reads it.
    assert Store(settings.db_path).get_grant(gid).dspace_token == "jwt"


def test_history_export_does_not_need_a_key(settings):
    store = Store(settings.db_path, TokenCipher(SECRET))
    store.audit(tool="t", result="ok")
    assert Store(settings.db_path).history()[0]["tool"] == "t"
    assert not os.path.exists(settings.key_file)


def test_migrates_plaintext_rows(settings):
    store = Store(settings.db_path, TokenCipher(SECRET))
    gid = store.create_grant("c1", USER, "x", 2e9)
    pid = store.create_pending("c1", {"redirect_uri": "http://localhost/cb"})
    # As written by version 0.1/0.2: plaintext.
    store._exec("UPDATE grants SET dspace_token = 'plain-jwt' WHERE id = ?", (gid,))
    store._exec("UPDATE pending SET dspace_token = 'plain-pending' WHERE id = ?", (pid,))
    revoked = store.create_grant("c1", USER, "y", 2e9)
    store.revoke_grant(revoked, "test")  # empty token, left alone

    assert store.migrate_tokens() == {"encrypted": 2, "revoked": 0}
    rows = raw(settings.db_path, "SELECT dspace_token FROM grants") + raw(settings.db_path, "SELECT dspace_token FROM pending")
    assert all(r[0] == "" or r[0].startswith(PREFIX) for r in rows)
    assert store.get_grant(gid).dspace_token == "plain-jwt"
    assert store.get_pending(pid)["dspace_token"] == "plain-pending"
    assert store.migrate_tokens() == {"encrypted": 0, "revoked": 0}


def test_rotation_and_lost_key(settings):
    old = Store(settings.db_path, TokenCipher("the old secret, long enough"))
    gid = old.create_grant("c1", USER, "jwt", 2e9)
    rotated = Store(settings.db_path, TokenCipher("the new secret, long enough", ["the old secret, long enough"]))
    assert rotated.migrate_tokens() == {"encrypted": 1, "revoked": 0}
    assert Store(settings.db_path, TokenCipher("the new secret, long enough")).get_grant(gid).dspace_token == "jwt"

    # A key nobody has any more: the grant is revoked, the user authorizes again.
    lost = Store(settings.db_path, TokenCipher("a completely different key!"))
    assert lost.migrate_tokens() == {"encrypted": 0, "revoked": 1}
    grant = lost.get_grant(gid)
    assert grant.revoked and grant.dspace_token == ""


def test_undecryptable_grant_revoked_on_read(settings):
    gid = Store(settings.db_path, TokenCipher(SECRET)).create_grant("c1", USER, "jwt", 2e9)
    other = Store(settings.db_path, TokenCipher("a completely different key!"))
    grant = other.get_grant(gid)
    assert grant.revoked and "MCP_SECRET_KEY" in grant.revoke_reason
    assert other.get_grant(gid).revoked
