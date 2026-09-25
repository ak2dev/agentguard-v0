"""HTTPS with public-IP validation and connection pinning, no proxies/redirects."""
import http.client
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urlsplit
from .contracts import canonical


def validate_url(url, allowed_hosts):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.hostname not in allowed_hosts or parsed.username or parsed.password or parsed.fragment or parsed.query or parsed.port not in (None, 443):
        raise ValueError("Endpoint must use HTTPS on an explicitly approved host, without credentials, query or fragment")
    if any(ord(c) < 33 or c == "\\" for c in url):
        raise ValueError("Invalid URL characters")
    addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)})
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("Private, local and reserved network destinations are forbidden")
    return parsed, addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, address, timeout):
        super().__init__(host, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, 443), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def https_request(url, allowed_hosts, *, body=None, headers=None, max_bytes=4 * 1024 * 1024, timeout=15, allowed_statuses=(200,)):
    parsed, addresses = validate_url(url, allowed_hosts)
    conn = PinnedHTTPS(parsed.hostname, addresses[0], timeout)
    deadline = time.monotonic() + timeout
    try:
        request_headers = {"Accept": "application/json", "Accept-Encoding": "identity", **(headers or {})}
        if body is not None:
            request_headers["Content-Type"] = "application/json"
        conn.request("POST" if body is not None else "GET", parsed.path or "/", body=canonical(body).encode() if body is not None else None, headers=request_headers)
        response = conn.getresponse()
        if response.status not in allowed_statuses or response.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("Remote request failed; redirects and encoded bodies are not accepted")
        content_length = response.getheader("Content-Length")
        if content_length and (not content_length.isdecimal() or int(content_length) > max_bytes):
            raise ValueError("Remote response size limit")
        chunks, size = [], 0
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("Remote response deadline")
            # read1 returns available bytes so trickle responses do not reset a full-body deadline.
            chunk = response.read1(min(65536, max_bytes + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise ValueError("Remote response size limit")
            chunks.append(chunk)
        return b"".join(chunks), dict(response.getheaders())
    finally:
        conn.close()


def json_request(url, hosts, **kwargs):
    content, headers = https_request(url, hosts, **kwargs)
    if "application/json" not in next((v for k, v in headers.items() if k.lower() == "content-type"), ""):
        raise ValueError("Unsupported MCP response type; streaming responses require a host transport adapter")
    return json.loads(content)
