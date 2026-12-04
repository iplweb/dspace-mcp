import base64
import os

import httpx
import pytest

from dspace_mcp import files
from dspace_mcp.files import (
    FileInputError,
    address_allowed,
    check_url,
    fetch_url,
    from_base64,
    resolve_public,
    safe_filename,
)

PUBLIC_IP = "93.184.215.14"


@pytest.mark.parametrize(
    "ip,allowed",
    [
        (PUBLIC_IP, True),
        ("2606:4700::1111", True),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.18.0.5", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("fd00::1", False),
        ("fe80::1%eth0", False),
        ("::ffff:127.0.0.1", False),
        ("224.0.0.1", False),
    ],
)
def test_address_allowed(ip, allowed):
    assert address_allowed(ip) is allowed


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.org/x", "gopher://x", "http:///nohost",
                                 "http://user:pw@example.org/x"])
def test_check_url_rejects(url):
    with pytest.raises(FileInputError):
        check_url(url)


def test_check_url_ports():
    assert check_url("https://example.org/a.pdf") == ("https", "example.org", 443)
    assert check_url("http://example.org:8080/a.pdf") == ("http", "example.org", 8080)


async def test_resolve_blocks_loopback():
    with pytest.raises(FileInputError, match="non-public"):
        await resolve_public("localhost", 80)
    with pytest.raises(FileInputError, match="non-public"):
        await resolve_public("127.0.0.1", 80)
    assert await resolve_public("127.0.0.1", 80, allow_private=True) == "127.0.0.1"
    assert await resolve_public(PUBLIC_IP, 80) == PUBLIC_IP


def test_safe_filename():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("C:\\Users\\x\\artykuł 1.pdf") == "artykuł 1.pdf"
    assert safe_filename("") == "file"
    assert safe_filename("a<b>|c.pdf") == "a_b_c.pdf"


def test_from_base64(tmp_path):
    blob = from_base64(base64.b64encode(b"%PDF-1.4 hello").decode(), None, None, 1000, str(tmp_path))
    assert blob.name == "file.pdf" and blob.mimetype == "application/pdf" and blob.size == 14
    assert open(blob.path, "rb").read() == b"%PDF-1.4 hello"
    blob.discard()
    assert not os.path.exists(blob.path)
    blob.discard()  # twice is fine
    data_url = "data:text/plain;base64," + base64.b64encode(b"hi").decode()
    assert from_base64(data_url, "a", None, 1000, str(tmp_path)).mimetype == "text/plain"


def test_from_base64_limits(tmp_path):
    with pytest.raises(FileInputError, match="too large"):
        from_base64(base64.b64encode(b"x" * 2000).decode(), "a.pdf", None, 1000, str(tmp_path))
    with pytest.raises(FileInputError, match="not valid base64"):
        from_base64("not base64!!", "a.pdf", None, 1000, str(tmp_path))


def handler_for(routes):
    def handler(request: httpx.Request) -> httpx.Response:
        return routes(request)
    return httpx.MockTransport(handler)


async def test_fetch_url_connects_to_checked_address(tmp_path):
    seen = []

    def routes(request):
        seen.append(request)
        return httpx.Response(200, content=b"%PDF-1.4", headers={"content-type": "application/pdf",
                                                                    "content-disposition": 'attachment; filename="p.pdf"'})

    blob = await fetch_url(f"https://{PUBLIC_IP}/download?id=1", None, 1000, str(tmp_path),
                           transport=handler_for(routes))
    assert blob.name == "p.pdf" and blob.mimetype == "application/pdf" and blob.size == 8
    assert seen[0].url.host == PUBLIC_IP and seen[0].headers["host"] == PUBLIC_IP
    assert seen[0].extensions["sni_hostname"] == PUBLIC_IP


async def test_fetch_url_redirect_to_internal_is_blocked(tmp_path):
    def routes(request):
        return httpx.Response(302, headers={"location": "http://127.0.0.1:8080/server/api"})

    with pytest.raises(FileInputError, match="non-public"):
        await fetch_url(f"http://{PUBLIC_IP}/x.pdf", None, 1000, str(tmp_path), transport=handler_for(routes))


async def test_fetch_url_size_limit(tmp_path):
    def routes(request):
        return httpx.Response(200, content=b"x" * 5000)

    with pytest.raises(FileInputError, match="too large"):
        await fetch_url(f"http://{PUBLIC_IP}/x.pdf", None, 1000, str(tmp_path), transport=handler_for(routes))
    assert os.listdir(tmp_path) == [], "partial file removed"


async def test_fetch_url_resolved_names_checked(tmp_path, monkeypatch):
    async def fake_resolve(host, port, allow_private=False):
        assert host == "files.example.org"
        raise FileInputError("files.example.org resolves to a non-public address (10.0.0.5); not fetched")

    monkeypatch.setattr(files, "resolve_public", fake_resolve)
    with pytest.raises(FileInputError, match="non-public"):
        await fetch_url("https://files.example.org/a.pdf", None, 1000, str(tmp_path))


async def test_fetch_url_network_error_is_a_file_error(tmp_path):
    def routes(request):
        raise httpx.ConnectError("connection refused")

    with pytest.raises(FileInputError, match="fetching the URL failed: ConnectError"):
        await fetch_url(f"http://{PUBLIC_IP}/x.pdf", None, 1000, str(tmp_path), transport=handler_for(routes))


async def test_fetch_url_broken_stream_leaves_no_file(tmp_path):
    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"%PDF"
            raise httpx.ReadError("reset")

    def routes(request):
        return httpx.Response(200, stream=Broken())

    with pytest.raises(FileInputError, match="ReadError"):
        await fetch_url(f"http://{PUBLIC_IP}/x.pdf", None, 1000, str(tmp_path), transport=handler_for(routes))
    assert os.listdir(tmp_path) == []
