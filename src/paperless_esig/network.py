"""One bounded HTTP request per short-lived process, with pinned public IPs."""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import queue
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote, unquote, urljoin, urlsplit


class FetchError(ValueError):
    pass


def destination(url: str):
    if len(url) > 2048 or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise FetchError("URL_FORBIDDEN")
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "\\" in url
        or parsed.fragment
        or "%" in parsed.hostname
        or parsed.port not in {None, 80 if parsed.scheme == "http" else 443}
    ):
        raise FetchError("URL_FORBIDDEN")
    for segment in parsed.path.split("/"):
        decoded = unquote(segment)
        if decoded in {".", ".."} or "/" in decoded or "\\" in decoded:
            raise FetchError("URL_FORBIDDEN")
    host = parsed.hostname.encode("idna").decode("ascii")
    # Only origin-form request targets with complete percent escapes.
    safe = "/%:@!$&'()*+,;="
    target = "/" + quote(parsed.path.removeprefix("/"), safe=safe)
    if parsed.query:
        target += "?" + quote(parsed.query, safe=safe + "?")
    if not re.fullmatch(
        r"/(?!/)(?:[a-zA-Z0-9._~:/?@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*", target
    ):
        raise FetchError("URL_FORBIDDEN")
    return (
        parsed,
        host,
        parsed.port or (443 if parsed.scheme == "https" else 80),
        target,
    )


TRANSITION_NETWORKS = tuple(
    map(
        ipaddress.ip_network,
        (
            "64:ff9b::/96",
            "64:ff9b:1::/48",
            "2001::/32",
            "2002::/16",
        ),
    )
)


def public_address(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
        and not address.is_loopback
        and not address.is_link_local
        and not (isinstance(address, ipaddress.IPv6Address) and address.is_site_local)
        and not (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped)
        and not any(address in network for network in TRANSITION_NETWORKS)
    )


def resolve(host: str, port: int):
    answers = queue.Queue()

    def lookup():
        try:
            answers.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError:
            answers.put(None)

    threading.Thread(target=lookup, daemon=True).start()
    try:
        records = answers.get(timeout=3)
    except queue.Empty as error:
        raise FetchError("DNS_TIMEOUT") from error
    if not records or not all(public_address(r[4][0]) for r in records):
        raise FetchError("ADDRESS_FORBIDDEN")
    return records[0]


def request(
    url: str, method: str, body: bytes, output: BinaryIO, limit: int, allowance: int
):
    requests = 0
    received = 0
    try:
        for hop in range(3):
            if requests >= allowance:
                raise FetchError("NETWORK_BUDGET")
            requests += 1
            parsed, host, port, target = destination(url)
            family, kind, proto, _, address = resolve(host, port)
            connection = http.client.HTTPConnection(address[0], port, timeout=3)
            connection.sock = socket.socket(family, kind, proto)
            connection.sock.settimeout(3)
            try:
                connection.sock.connect(address)
                peer = connection.sock.getpeername()[0]
                if peer != address[0] or not public_address(peer):
                    raise FetchError("ADDRESS_FORBIDDEN")
                if parsed.scheme == "https":
                    context = ssl.create_default_context()
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                    connection.sock = context.wrap_socket(
                        connection.sock, server_hostname=host
                    )
                connection.sock.settimeout(5)
                headers = {
                    "Host": host,
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                }
                if method == "POST":
                    headers["Content-Type"] = "application/ocsp-request"
                connection.request(
                    method,
                    target,
                    body=body if method == "POST" else None,
                    headers=headers,
                )
                response = connection.getresponse()
                if response.status in {301, 302, 303, 307, 308}:
                    if (
                        method != "GET"
                        or hop == 2
                        or not response.getheader("Location")
                    ):
                        raise FetchError("REDIRECT_FORBIDDEN")
                    target = urljoin(url, response.getheader("Location"))
                    destination(target)
                    if parsed.scheme == "https" and urlsplit(target).scheme != "https":
                        raise FetchError("REDIRECT_FORBIDDEN")
                    url = target
                    continue
                if (
                    response.status != 200
                    or response.getheader("Content-Encoding", "identity") != "identity"
                ):
                    raise FetchError("HTTP_ERROR")
                if (
                    response.getheader("Content-Length")
                    and int(response.getheader("Content-Length")) > limit
                ):
                    raise FetchError("RESPONSE_LIMIT")
                while chunk := response.read(65536):
                    received += len(chunk)
                    if received > limit:
                        raise FetchError("RESPONSE_LIMIT")
                    output.write(chunk)
                return {"url": url, "requests": requests, "bytes": received}
            finally:
                connection.close()
        raise FetchError("REDIRECT_FORBIDDEN")
    except (OSError, http.client.HTTPException, ValueError) as error:
        return {
            "error": str(error) if isinstance(error, FetchError) else "NETWORK_ERROR",
            "requests": requests,
            "bytes": received,
        }


class Network:
    def __init__(self, directory: Path, deadline: float, *, enabled=True):
        self.enabled = enabled
        self.directory = directory
        self.deadline = deadline
        self.requests = 0
        self.bytes = 0
        self.cache = {}

    def fetch(self, url: str, limit: int, body: bytes | None = None):
        if not self.enabled:
            raise FetchError("NETWORK_DISABLED")
        method = "POST" if body is not None else "GET"
        key = (url, method, hashlib.sha256(body or b"").hexdigest())
        if key in self.cache:
            return self.cache[key]
        if self.requests >= 16 or self.bytes >= 64 * 1024 * 1024:
            raise FetchError("NETWORK_BUDGET")
        payload = {
            "url": url,
            "method": method,
            "body": base64.b64encode(body or b"").decode(),
            "limit": min(limit, 64 * 1024 * 1024 - self.bytes),
            "allowance": 16 - self.requests,
        }
        remaining = min(10, self.deadline - time.monotonic())
        if remaining <= 0:
            raise FetchError("CHECK_TIMEOUT")
        fd, name = tempfile.mkstemp(dir=self.directory, prefix="download-")
        output = Path(name)
        try:
            result = subprocess.run(
                [sys.executable, "-m", "paperless_esig.network"],
                input=json.dumps(dict(payload, fd=fd)).encode(),
                pass_fds=(fd,),
                capture_output=True,
                timeout=remaining,
                check=True,
            )
            if len(result.stdout) > 8192:
                raise FetchError("NETWORK_ERROR")
            info = json.loads(result.stdout)
            self.requests += info["requests"]
            self.bytes += info["bytes"]
            if "error" in info:
                raise FetchError(info["error"])
            self.cache[key] = output, info
            return self.cache[key]
        except subprocess.TimeoutExpired as error:
            # The child may have followed two redirects and read up to its byte limit.
            self.requests += min(3, payload["allowance"])
            self.bytes += payload["limit"]
            raise FetchError("REQUEST_TIMEOUT") from error
        except (subprocess.SubprocessError, ValueError, KeyError) as error:
            if isinstance(error, FetchError):
                raise
            self.requests = 16
            raise FetchError("NETWORK_ERROR") from error
        finally:
            os.close(fd)
            if key not in self.cache:
                output.unlink(missing_ok=True)


if __name__ == "__main__":
    data = json.load(sys.stdin)
    with os.fdopen(data["fd"], "wb") as output:
        info = request(
            data["url"],
            data["method"],
            base64.b64decode(data["body"]),
            output,
            data["limit"],
            data["allowance"],
        )
    print(json.dumps(info))
