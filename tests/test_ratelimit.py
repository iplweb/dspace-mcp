import logging
from dataclasses import replace

from starlette.testclient import TestClient

from dspace_mcp.app import RedactSecretPaths, create_app
from dspace_mcp.dspace import DSpaceAuthError
from dspace_mcp.ratelimit import LoginRateLimiter

from .conftest import make_jwt


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def limiter(clock, ip=5, email=3, window=600, lockout=60, lockout_max=600):
    return LoginRateLimiter(ip, email, window, lockout, lockout_max, clock=clock)


def test_email_lockout_and_backoff():
    clock = Clock()
    rl = limiter(clock)
    for _ in range(2):
        rl.failure("1.1.1.1", "A@b.c")
    assert rl.retry_after("1.1.1.1", "a@b.c") == 0
    rl.failure("2.2.2.2", "a@B.c ")  # same e-mail, normalised, from elsewhere
    assert rl.retry_after("9.9.9.9", "a@b.c") == 60
    assert rl.retry_after("9.9.9.9", "other@b.c") == 0
    # Attempts during the lockout do not count and do not extend it.
    rl.failure("9.9.9.9", "a@b.c")
    clock.now += 61
    assert rl.retry_after(None, "a@b.c") == 0
    for _ in range(3):
        rl.failure("3.3.3.3", "a@b.c")
    assert rl.retry_after(None, "a@b.c") == 120  # doubled
    clock.now += 121
    for _ in range(3):
        rl.failure("4.4.4.4", "a@b.c")
    assert rl.retry_after(None, "a@b.c") == 240


def test_backoff_capped_and_reset_after_quiet_window():
    clock = Clock()
    rl = limiter(clock, email=1, lockout=100, lockout_max=250)
    waits = []
    for _ in range(4):
        rl.failure(None, "a@b.c")
        waits.append(rl.retry_after(None, "a@b.c"))
        clock.now += waits[-1] + 1
    assert waits == [100, 200, 250, 250]
    clock.now += 601  # quiet for longer than the window
    rl.failure(None, "a@b.c")
    assert rl.retry_after(None, "a@b.c") == 100


def test_ip_lockout_independent_of_email():
    clock = Clock()
    rl = limiter(clock)
    for i in range(5):
        rl.failure("1.1.1.1", f"user{i}@b.c")
    assert rl.retry_after("1.1.1.1", "new@b.c") == 60
    assert rl.retry_after("2.2.2.2", "user0@b.c") == 0


def test_window_slides():
    clock = Clock()
    rl = limiter(clock)
    rl.failure(None, "a@b.c")
    rl.failure(None, "a@b.c")
    clock.now += 601
    rl.failure(None, "a@b.c")
    assert rl.retry_after(None, "a@b.c") == 0


def test_success_clears_email_not_ip():
    clock = Clock()
    rl = limiter(clock, ip=3)
    rl.failure("1.1.1.1", "a@b.c")
    rl.failure("1.1.1.1", "a@b.c")
    rl.success("a@b.c")
    rl.failure("1.1.1.1", "a@b.c")
    assert rl.retry_after(None, "a@b.c") == 0
    assert rl.retry_after("1.1.1.1", None) == 60


def test_zero_disables():
    clock = Clock()
    rl = limiter(clock, ip=0, email=0)
    for _ in range(50):
        rl.failure("1.1.1.1", "a@b.c")
    assert rl.retry_after("1.1.1.1", "a@b.c") == 0


class FakeDSpace:
    def __init__(self):
        self.logins = 0

    async def login(self, email, password):
        self.logins += 1
        if password != "right":
            raise DSpaceAuthError("refused", 401)
        return make_jwt(2e9)

    async def status(self, token):
        return {"uuid": "u1", "email": "a@b.c", "name": "A"}


def _login_form(client, app, pid):
    page = client.get(f"/mcp/consent?req={pid}&lang=en")
    csrf = page.text.split('name="csrf" value="')[1].split('"')[0]
    return {"req": pid, "csrf": csrf, "lang": "en", "email": "a@b.c"}


def test_login_form_rate_limited(settings):
    app = create_app(replace(settings, login_max_failures_email=2, login_lockout=120))
    store = app.state.store
    fake = FakeDSpace()
    store.save_client("c1", {"client_id": "c1", "client_name": "T", "redirect_uris": ["http://localhost/cb"]})
    pid = store.create_pending("c1", {"redirect_uri": "http://localhost/cb", "scopes": None, "state": "s"})
    with TestClient(app, base_url="https://repo.example.org") as client:
        consent = app.state.consent_pages
        consent.dspace = fake
        form = _login_form(client, app, pid)
        for _ in range(2):
            r = client.post("/mcp/login", data={**form, "password": "wrong"})
            assert r.status_code == 200 and "did not accept" in r.text
        r = client.post("/mcp/login", data={**form, "password": "right"}, follow_redirects=False)
        assert r.status_code == 429 and "Too many failed login attempts" in r.text
        assert r.headers["retry-after"] == "120"
        assert fake.logins == 2  # the locked-out attempt never reached DSpace


def test_upload_needs_content_length(settings):
    app = create_app(settings)
    store = app.state.store
    with TestClient(app, base_url="https://repo.example.org") as client:
        gid = store.create_grant("c1", {"uuid": "u1", "email": "a@b.c", "name": "A"}, "jwt", 2e9)
        _, token, _ = store.create_upload(gid, 1800)

        def chunks():
            yield b"--x\r\n"

        r = client.post(f"/mcp/upload/{token}", content=chunks(),
                        headers={"Content-Type": "multipart/form-data; boundary=x"})
        assert r.status_code == 411


def test_access_log_redacts_upload_token():
    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                               ("1.2.3.4", "POST", "/mcp/upload/s3cr3t-token?lang=en", "1.1", 200), None)
    RedactSecretPaths().filter(record)
    assert "s3cr3t" not in record.getMessage() and "/mcp/upload/<redacted>?lang=en" in record.getMessage()
