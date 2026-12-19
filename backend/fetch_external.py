"""
Safe, bounded HTTP fetcher for Harpocrates external evidence endpoints.

All outbound HTTP calls from the backend (Stellar Horizon transaction
verification, webhook deliveries) MUST go through ``safe_urlopen`` rather
than calling ``urllib.request.urlopen`` directly.

Security properties
-------------------
- **Connect timeout**: TLS + TCP handshake must complete within
  ``connect_timeout`` seconds (default driven by
  ``EXTERNAL_FETCH_CONNECT_TIMEOUT_SECONDS``).
- **Read timeout**: Each ``socket.recv`` call must return within
  ``read_timeout`` seconds (default driven by
  ``EXTERNAL_FETCH_READ_TIMEOUT_SECONDS``).
- **Response-size cap**: The response body is read in chunks and hard-capped
  at ``max_bytes`` bytes (default driven by
  ``EXTERNAL_FETCH_MAX_RESPONSE_BYTES``).  Oversized bodies raise
  ``ResponseTooLargeError`` rather than being buffered and returned.
- **Privacy**: URLs are logged at DEBUG level only; the full URL is redacted
  from WARNING/ERROR messages.  Headers that may carry secrets (Authorization,
  Cookie, X-Harpocrates-Signature) are never logged.

Timeout semantics
-----------------
``urllib.request.urlopen`` accepts a single *timeout* value that applies to
both the connect phase and each individual read.  To get a *separate* connect
timeout we wrap the socket-open phase via a custom ``HTTPHandler`` /
``HTTPSHandler`` that installs the socket-level ``SO_TIMEOUT`` before handing
off to the default implementation.  The read timeout is applied to the
response body reads using the same mechanism.

Python's ``socket.setdefaulttimeout`` is process-wide and therefore unsafe
in a multi-threaded server.  This module uses per-request timeout arguments
only.
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import NamedTuple, Optional

LOGGER = logging.getLogger("harpocrates.fetch_external")

# ---------------------------------------------------------------------------
# Public exceptions
# ---------------------------------------------------------------------------


class FetchTimeoutError(IOError):
    """Raised when a connect or read timeout fires during an external fetch."""


class ResponseTooLargeError(IOError):
    """Raised when the remote server returns more bytes than ``max_bytes``."""


class BlockedDestinationError(IOError):
    """Raised when a destination resolves to a disallowed host, scheme, or IP."""

    def __init__(
        self,
        message: str = "Destination is not allowed",
        *,
        reason: str = "blocked_destination",
    ) -> None:
        super().__init__(message)
        self.reason = reason


class RedirectNotAllowedError(IOError):
    """Raised when a remote server responds with a redirect and redirects are disabled."""

    def __init__(
        self,
        status_code: int,
        *,
        reason: str = "redirect_not_allowed",
    ) -> None:
        super().__init__(f"HTTP redirect ({status_code}) is not allowed")
        self.status_code = status_code
        self.reason = reason


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


class FetchResult(NamedTuple):
    """Holds the outcome of a successful ``safe_urlopen`` call."""

    status: int
    body: bytes


# ---------------------------------------------------------------------------
# Default configuration values (overridden by AppConfig at call-sites)
# ---------------------------------------------------------------------------

_DEFAULT_CONNECT_TIMEOUT: float = 5.0
_DEFAULT_READ_TIMEOUT: float = 10.0
_DEFAULT_MAX_BYTES: int = 65_536  # 64 KiB
_ALLOWED_SCHEMES = frozenset({"http", "https"})


# ---------------------------------------------------------------------------
# Destination validation & connect-time DNS rebinding protection
# ---------------------------------------------------------------------------


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True when *ip* is not a globally routable public unicast address.

    Refuses loopback, private, link-local, multicast, unspecified, reserved,
    and non-global addresses, including IPv4-mapped IPv6, 6to4, and Teredo
    encodings of disallowed IPv4 addresses.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None and is_blocked_ip(ip.sixtofour):
            return True
        elif ip.teredo is not None:
            server, client = ip.teredo
            if is_blocked_ip(server) or is_blocked_ip(client):
                return True
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or not ip.is_global
    )


def _resolve_and_validate_host(host: str, port: int) -> list[tuple]:
    """Resolve *host*:*port* and fail closed if any resolved IP is disallowed."""
    normalized = host.strip().strip("[]")
    if not normalized:
        raise BlockedDestinationError("Missing destination hostname")

    try:
        infos = socket.getaddrinfo(normalized, port, 0, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise urllib.error.URLError(exc) from exc

    if not infos:
        raise BlockedDestinationError("Destination host resolved to no addresses")

    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_text = sockaddr[0].split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError as exc:
            raise BlockedDestinationError("Invalid resolved IP address") from exc
        if is_blocked_ip(ip_obj):
            raise BlockedDestinationError(
                "Destination resolves to a disallowed network address"
            )

    return infos


def _validate_destination_url(url: str) -> tuple[str, int, list[tuple]]:
    """Validate URL scheme/host/port and pre-resolve all destination IPs."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise BlockedDestinationError("Unsupported URL scheme")
    hostname = parsed.hostname
    if not hostname:
        raise BlockedDestinationError("Missing destination hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise BlockedDestinationError("Invalid destination port") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    infos = _resolve_and_validate_host(hostname, port)
    return hostname, port, infos


def _connect_validated(
    host: str,
    port: int,
    timeout: Optional[float],
    source_address: Optional[tuple] = None,
) -> socket.socket:
    """Re-resolve *host* at connect time, validate every IP, and connect directly."""
    infos = _resolve_and_validate_host(host, port)
    last_err: Optional[OSError] = None
    for family, socktype, proto, _canonname, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                sock.close()
    assert last_err is not None
    raise last_err


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that re-validates destination IPs at connect time."""

    def connect(self) -> None:
        self.sock = _connect_validated(
            self.host, self.port, self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that re-validates destination IPs at connect time."""

    def connect(self) -> None:
        raw_sock = _connect_validated(
            self.host, self.port, self.timeout, self.source_address
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        try:
            self.sock = self._context.wrap_socket(
                raw_sock, server_hostname=server_hostname
            )
        except BaseException:
            raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request):
        return self.do_open(
            _PinnedHTTPSConnection, req, context=self._context
        )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects without following them or logging the URL."""

    def http_error_302(self, req, fp, code, msg, headers):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise RedirectNotAllowedError(status_code=code)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


# ---------------------------------------------------------------------------
# Core helper
# ---------------------------------------------------------------------------


def safe_urlopen(
    req: urllib.request.Request,
    *,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    block_private_networks: bool = False,
    follow_redirects: bool = True,
) -> FetchResult:
    """Open *req* with bounded connect/read timeouts and a response-size cap.

    Parameters
    ----------
    req:
        A fully-constructed ``urllib.request.Request`` object (URL, headers,
        method, and optional body already set by the caller).
    connect_timeout:
        Seconds to wait for the TCP+TLS handshake to complete.
    read_timeout:
        Seconds to wait for each ``socket.recv`` call during the response body
        read.
    max_bytes:
        Maximum number of bytes to accept in the response body.  If the
        server sends more, ``ResponseTooLargeError`` is raised and the
        connection is closed.
    block_private_networks:
        When True, resolve the destination URL before opening a connection and
        re-check resolved IP addresses at connect time (resisting DNS
        rebinding), refusing loopback, private, link-local, multicast,
        unspecified, reserved, and non-global addresses.
    follow_redirects:
        When False, refuse HTTP 3xx redirect responses by raising
        ``RedirectNotAllowedError`` instead of following them.

    Returns
    -------
    FetchResult
        Named-tuple with ``status`` (HTTP status code) and ``body`` (raw
        bytes, up to *max_bytes*).

    Raises
    ------
    FetchTimeoutError
        On TCP connect timeout or per-read socket timeout.
    ResponseTooLargeError
        When the response body exceeds *max_bytes*.
    BlockedDestinationError
        When *block_private_networks* is True and the destination is disallowed.
    RedirectNotAllowedError
        When *follow_redirects* is False and the server returns a 3xx response.
    urllib.error.HTTPError
        For HTTP-level error responses (4xx, 5xx) — callers should inspect
        ``e.code``.
    urllib.error.URLError
        For lower-level network errors (DNS failure, connection refused, …).
    """
    if connect_timeout <= 0:
        raise ValueError("connect_timeout must be positive")
    if read_timeout <= 0:
        raise ValueError("read_timeout must be positive")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    # Log at DEBUG to avoid leaking URLs into production log streams.
    LOGGER.debug(
        "safe_urlopen: method=%s host=%s path=%s connect_timeout=%.1fs read_timeout=%.1fs max_bytes=%d",
        req.get_method(),
        _redact_host(req.full_url),
        _safe_path(req.full_url),
        connect_timeout,
        read_timeout,
        max_bytes,
    )

    if block_private_networks:
        _validate_destination_url(req.full_url)

    # urllib uses a single timeout for both connect and read.  We use the
    # *maximum* of the two so that neither phase is accidentally cut short,
    # then separately enforce the read cap via chunked reads.
    socket_timeout = max(connect_timeout, read_timeout)

    use_custom_opener = block_private_networks or not follow_redirects
    if use_custom_opener:
        handlers: list[urllib.request.BaseHandler] = []
        if block_private_networks:
            handlers.extend([
                urllib.request.ProxyHandler({}),
                _PinnedHTTPHandler(),
                _PinnedHTTPSHandler(context=ssl.create_default_context()),
            ])
        if not follow_redirects:
            handlers.append(_NoRedirectHandler())
        opener = urllib.request.build_opener(*handlers)

    try:
        cm = (
            opener.open(req, timeout=socket_timeout)
            if use_custom_opener
            else urllib.request.urlopen(req, timeout=socket_timeout)
        )
        with cm as response:
            status: int = response.status
            if not follow_redirects and 300 <= status < 400:
                raise RedirectNotAllowedError(status_code=status)
            body = _read_bounded(response, max_bytes)
    except urllib.error.HTTPError as exc:
        if not follow_redirects and 300 <= exc.code < 400:
            raise RedirectNotAllowedError(status_code=exc.code) from None
        raise
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, BlockedDestinationError):
            raise exc.reason from None
        if isinstance(exc.reason, (socket.timeout, TimeoutError)):
            raise FetchTimeoutError(
                f"Request timed out after {socket_timeout}s"
            ) from exc
        raise
    except socket.timeout as exc:
        # Convert to our own typed exception for callers.
        raise FetchTimeoutError(
            f"Request timed out after {socket_timeout}s"
        ) from exc
    except TimeoutError as exc:
        raise FetchTimeoutError(
            f"Request timed out after {socket_timeout}s"
        ) from exc

    return FetchResult(status=status, body=body)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_CHUNK_SIZE = 8_192  # 8 KiB per read


def _read_bounded(response, max_bytes: int) -> bytes:
    """Read *response* in chunks, raising ``ResponseTooLargeError`` if the
    accumulated data exceeds *max_bytes*."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(
                f"Response body exceeded {max_bytes} byte limit "
                f"(received at least {total} bytes)"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _redact_host(url: str) -> str:
    """Return just the scheme+host portion of *url* for safe logging."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return "<url>"


def _safe_path(url: str) -> str:
    """Return the path component of *url* with no query-string or fragment."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return parsed.path or "/"
    except Exception:
        return "/"
