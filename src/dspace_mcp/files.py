# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Files for new submissions: base64 from a tool argument, a URL, or the one-time
upload page. Everything ends up as a temporary file on disk.

The URL fetch guards against SSRF: http/https only, default ports or any port but
only to public addresses. The host is resolved once, every address is checked, and
the connection goes to the checked address (Host header and TLS SNI keep the name),
so DNS rebinding cannot swap in an internal address. Redirects are followed by hand
and checked the same way.
"""

import asyncio
import base64
import binascii
import ipaddress
import mimetypes
import os
import re
import socket
import tempfile
from dataclasses import dataclass
from email.message import Message
from typing import Any
from urllib.parse import unquote, urljoin, urlparse, urlunparse

import httpx

MAX_REDIRECTS = 5
SAFE_NAME_RE = re.compile(r"[^\w.\- ()]+", re.UNICODE)


class FileInputError(ValueError):
    """The file could not be taken (too large, bad URL, blocked address...)."""


@dataclass
class FileBlob:
    path: str
    name: str
    mimetype: str
    size: int

    def discard(self) -> None:
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass  # already removed


def safe_filename(name: str | None, default: str = "file") -> str:
    name = os.path.basename((name or "").replace("\\", "/")).strip()
    name = SAFE_NAME_RE.sub("_", name).strip(" .")
    return name[:200] or default


def guess_mimetype(name: str, declared: str | None = None) -> str:
    declared = (declared or "").split(";")[0].strip().lower()
    if declared and declared not in ("application/octet-stream", "binary/octet-stream"):
        return declared
    return mimetypes.guess_type(name)[0] or "application/octet-stream"


def _temp_file(directory: str) -> tuple[int, str]:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return tempfile.mkstemp(dir=directory, prefix="file-")


def from_base64(data: str, name: str | None, mimetype: str | None, max_bytes: int, directory: str) -> FileBlob:
    data = re.sub(r"\s+", "", data or "")
    if data.startswith("data:") and "," in data:  # data: URL
        header, data = data.split(",", 1)
        mimetype = mimetype or header[5:].split(";")[0]
    if len(data) * 3 // 4 > max_bytes:
        raise FileInputError(
            f"file too large for base64 ({len(data) * 3 // 4} bytes, limit {max_bytes}); use file_url or an upload link"
        )
    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FileInputError(f"file_base64 is not valid base64: {exc}") from None
    if not raw:
        raise FileInputError("file_base64 is empty")
    fd, path = _temp_file(directory)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    name = safe_filename(name, "file.pdf" if raw.startswith(b"%PDF") else "file")
    return FileBlob(path, name, guess_mimetype(name, mimetype), len(raw))


# --- URL fetch -----------------------------------------------------------------


def address_allowed(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def check_url(url: str) -> tuple[str, str, int]:
    """(scheme, host, port) of an acceptable URL, or FileInputError."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise FileInputError("only http and https URLs can be fetched")
    if not parsed.hostname:
        raise FileInputError("URL without a host")
    if parsed.username or parsed.password:
        raise FileInputError("URLs with credentials are not accepted")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise FileInputError("bad port in URL") from None
    return parsed.scheme, parsed.hostname, port


async def resolve_public(host: str, port: int, allow_private: bool = False) -> str:
    """One address of the host; every address it resolves to must be public."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise FileInputError(f"cannot resolve {host}: {exc}") from None
    addrs = [info[4][0] for info in infos]
    if not addrs:
        raise FileInputError(f"cannot resolve {host}")
    if not allow_private:
        blocked = [a for a in addrs if not address_allowed(a)]
        if blocked:
            raise FileInputError(f"{host} resolves to a non-public address ({blocked[0]}); not fetched")
    return addrs[0]


def _filename_from(resp: httpx.Response, url: str) -> str | None:
    cd = resp.headers.get("content-disposition")
    if cd:
        msg = Message()
        msg["content-disposition"] = cd
        name = msg.get_filename()
        if name:
            return name
    tail = unquote(urlparse(url).path.rsplit("/", 1)[-1])
    return tail or None


async def fetch_url(
    url: str,
    name: str | None,
    max_bytes: int,
    directory: str,
    allow_private: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FileBlob:
    try:
        return await _fetch_url(url, name, max_bytes, directory, allow_private, transport)
    except httpx.HTTPError as exc:
        # Not DSpace's fault: report it as a problem with the given URL.
        raise FileInputError(f"fetching the URL failed: {exc.__class__.__name__}: {exc}") from None


async def _fetch_url(
    url: str,
    name: str | None,
    max_bytes: int,
    directory: str,
    allow_private: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FileBlob:
    async with httpx.AsyncClient(timeout=60, follow_redirects=False, transport=transport) as http:
        for _ in range(MAX_REDIRECTS + 1):
            scheme, host, port = check_url(url)
            ip = await resolve_public(host, port, allow_private)
            parsed = urlparse(url)
            netloc_ip = f"[{ip}]" if ":" in ip else ip
            target = urlunparse(parsed._replace(netloc=f"{netloc_ip}:{port}"))
            default_port = port == (443 if scheme == "https" else 80)
            headers = {"Host": host if default_port else f"{host}:{port}", "User-Agent": "dspace-mcp"}
            extensions: dict[str, Any] = {"sni_hostname": host} if scheme == "https" else {}
            req = http.build_request("GET", target, headers=headers, extensions=extensions)
            resp = await http.send(req, stream=True)
            try:
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    url = urljoin(url, resp.headers["location"])
                    continue
                if resp.status_code != 200:
                    raise FileInputError(f"fetching the URL failed: HTTP {resp.status_code}")
                length = resp.headers.get("content-length")
                if length and length.isdigit() and int(length) > max_bytes:
                    raise FileInputError(f"file too large ({length} bytes, limit {max_bytes})")
                fd, path = _temp_file(directory)
                size = 0
                try:
                    with os.fdopen(fd, "wb") as f:
                        async for chunk in resp.aiter_bytes():
                            size += len(chunk)
                            if size > max_bytes:
                                raise FileInputError(f"file too large (over {max_bytes} bytes)")
                            f.write(chunk)
                except BaseException:
                    os.unlink(path)  # no partial files left behind; the error propagates
                    raise
                if size == 0:
                    os.unlink(path)
                    raise FileInputError("the URL returned an empty file")
                fname = safe_filename(name or _filename_from(resp, url))
                return FileBlob(path, fname, guess_mimetype(fname, resp.headers.get("content-type")), size)
            finally:
                await resp.aclose()
        raise FileInputError("too many redirects")
