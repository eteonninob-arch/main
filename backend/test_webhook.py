import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

from fetch_external import (
    BlockedDestinationError,
    FetchResult,
    RedirectNotAllowedError,
    is_blocked_ip,
    safe_urlopen,
)
from webhook import (
    FAILURE_REASON_BLOCKED_DESTINATION,
    FAILURE_REASON_REDIRECT_NOT_ALLOWED,
    MAX_RETRIES,
    RETRY_BACKOFF_SECONDS,
    dispatch_webhook,
    queue_webhook_deliveries,
    sign_payload,
    validate_event_types,
)

DOC_PATH = Path(__file__).resolve().parent / "docs" / "webhooks.md"

SAMPLE_PAYLOAD = {
    "event_type": "embed",
    "video_hash": "a" * 64,
}
SAMPLE_BODY = (
    '{"event_type":"embed","video_hash":"'
    + "a" * 64
    + '"}'
)
SAMPLE_SECRET = "whsec_test_secret"
SAMPLE_TIMESTAMP = 1700000000
SAMPLE_SIGNATURE = "279de12b5d5c5157d75c884b6cad8caef222af865638c922969ed4e920c5beaf"


def test_sign_payload_documented_sample():
    body = json.dumps(SAMPLE_PAYLOAD, separators=(",", ":")).encode("utf-8")

    assert body == SAMPLE_BODY.encode("utf-8")
    assert sign_payload(body, SAMPLE_SECRET, SAMPLE_TIMESTAMP) == SAMPLE_SIGNATURE


def test_documentation_contains_verified_sample():
    document = DOC_PATH.read_text(encoding="utf-8")

    assert SAMPLE_BODY in document
    assert SAMPLE_SECRET in document
    assert str(SAMPLE_TIMESTAMP) in document
    assert f"v1={SAMPLE_SIGNATURE}" in document


def test_documented_header_verifies_with_snippet_logic():
    header = f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    parts = {}
    for item in header.split(","):
        key, separator, value = item.strip().partition("=")
        assert separator
        parts[key] = value

    signed = f"{int(parts['t'])}.".encode("utf-8") + SAMPLE_BODY.encode("utf-8")
    expected = hmac.new(
        SAMPLE_SECRET.encode("utf-8"), signed, hashlib.sha256
    ).hexdigest()

    assert hmac.compare_digest(expected, parts["v1"])


def test_retry_constants_match_documentation():
    assert MAX_RETRIES == 5
    assert RETRY_BACKOFF_SECONDS == [10, 60, 300, 3600, 86400]


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_success(mock_safe_urlopen, mock_update):
    mock_safe_urlopen.return_value = FetchResult(status=200, body=b"ok")

    delivery = {
        "delivery_id": 1,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": {"event_type": "embed"},
    }
    dispatch_webhook(delivery)

    mock_update.assert_called_once_with(1, True, 200, 0)


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_failure(mock_safe_urlopen, mock_update):
    mock_safe_urlopen.side_effect = urllib.error.HTTPError(
        "http://example.com", 500, "Internal Error", {}, None
    )

    delivery = {
        "delivery_id": 2,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 1,
        "payload": {"event_type": "extract"},
    }
    dispatch_webhook(delivery)

    mock_update.assert_called_once_with(2, False, 500, 1)


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
@mock.patch("webhook.time.time", return_value=SAMPLE_TIMESTAMP)
def test_dispatch_webhook_sends_documented_signature(
    _mock_time, mock_safe_urlopen, _mock_update
):
    mock_safe_urlopen.return_value = FetchResult(status=204, body=b"")

    delivery = {
        "delivery_id": 3,
        "url": "http://example.com/webhook",
        "secret_key": SAMPLE_SECRET,
        "retry_count": 0,
        "payload": SAMPLE_PAYLOAD,
    }
    dispatch_webhook(delivery)

    request = mock_safe_urlopen.call_args.args[0]
    assert request.data == SAMPLE_BODY.encode("utf-8")
    assert request.get_header("X-harpocrates-signature") == (
        f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    )


def _queue_connection(event_row):
    cursor = mock.MagicMock()
    cursor.fetchone.return_value = event_row

    cursor_context = mock.MagicMock()
    cursor_context.__enter__.return_value = cursor

    connection = mock.MagicMock()
    connection.cursor.return_value = cursor_context

    connection_context = mock.MagicMock()
    connection_context.__enter__.return_value = connection

    return connection, cursor, connection_context


def _inserted_subscription_ids(cursor):
    return [
        call.args[1]
        for call in cursor.execute.call_args_list
        if "insert into webhook_deliveries" in call.args[0].lower()
    ]


def test_queue_deliveries_filtered():
    subs = [
        {"id": 1, "event_types": ["register"]},
        {"id": 2, "event_types": ["embed"]},
    ]
    connection, cursor, context = _queue_connection({"event_type": "register"})

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(7)

    assert _inserted_subscription_ids(cursor) == [(1, 7)]
    connection.commit.assert_called_once()


def test_queue_deliveries_unfiltered():
    subs = [
        {"id": 1, "event_types": None},
        {"id": 2, "event_types": ["embed"]},
    ]
    connection, cursor, context = _queue_connection({"event_type": "register"})

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(8)

    assert _inserted_subscription_ids(cursor) == [(1, 8)]
    connection.commit.assert_called_once()


def test_queue_deliveries_missing_event_is_ignored():
    subs = [{"id": 1, "event_types": None}]
    _connection, cursor, context = _queue_connection(None)

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(999)

    assert _inserted_subscription_ids(cursor) == []


def test_validate_event_types_allows_known():
    assert validate_event_types(["registration", "revocation"]) == [
        "registration",
        "revocation",
    ]
    assert validate_event_types(None) is None


def test_validate_event_types_rejects_unknown():
    with pytest.raises(ValueError):
        validate_event_types(["embed"])


def _dispatch_and_capture(mock_safe_urlopen, delivery):
    mock_safe_urlopen.return_value = FetchResult(status=204, body=b"")
    dispatch_webhook(delivery)
    return mock_safe_urlopen.call_args.args[0]


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_sends_delivery_attempt_and_event_headers(
    mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 42,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": {"event_type": "register", "proof_id": "b" * 64},
    })

    assert request.get_header("X-harpocrates-delivery") == "42"
    assert request.get_header("X-harpocrates-attempt") == "1"
    assert request.get_header("X-harpocrates-event") == "register"


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_attempt_header_counts_retries(
    mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 7,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 3,
        "payload": {"event_type": "embed"},
    })

    assert request.get_header("X-harpocrates-delivery") == "7"
    assert request.get_header("X-harpocrates-attempt") == "4"


@pytest.mark.parametrize("payload", [
    {"video_hash": "a" * 64},
    {"event_type": None},
    {"event_type": ""},
    {"event_type": "bad\r\nInjected: yes"},
])
@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_omits_event_header_without_safe_event_type(
    mock_safe_urlopen, _mock_update, payload
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 9,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": payload,
    })

    assert request.get_header("X-harpocrates-event") is None
    assert request.get_header("X-harpocrates-delivery") == "9"
    assert request.get_header("X-harpocrates-attempt") == "1"


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
@mock.patch("webhook.time.time", return_value=SAMPLE_TIMESTAMP)
def test_new_headers_leave_signature_and_body_unchanged(
    _mock_time, mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 3,
        "url": "http://example.com/webhook",
        "secret_key": SAMPLE_SECRET,
        "retry_count": 2,
        "payload": SAMPLE_PAYLOAD,
    })

    assert request.data == SAMPLE_BODY.encode("utf-8")
    assert request.get_header("X-harpocrates-signature") == (
        f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    )
    header_values = [
        request.get_header("X-harpocrates-delivery"),
        request.get_header("X-harpocrates-attempt"),
    ]
    assert header_values == ["3", "3"]
    for value in header_values:
        assert "a" * 64 not in value


# ── SSRF / private-network blocking & no-redirect enforcement ──────────────


def _addrinfo_for(ip_str: str, port: int = 80) -> tuple:
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address):
        return (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip_str, port, 0, 0))
    return (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip_str, port))


@pytest.mark.parametrize("ip_str", [
    "127.0.0.1",
    "127.255.255.254",
    "::1",
    "::ffff:127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.10",
    "fc00::1",
    "fd12:3456:789a::1",
    "::ffff:10.0.0.1",
    "169.254.169.254",
    "fe80::1",
    "::ffff:169.254.169.254",
    "224.0.0.1",
    "ff02::1",
    "0.0.0.0",
    "::",
    "::ffff:0.0.0.0",
    "100.64.0.1",
    "240.0.0.1",
])
def test_is_blocked_ip_refuses_disallowed_addresses(ip_str):
    assert is_blocked_ip(ipaddress.ip_address(ip_str)) is True


@pytest.mark.parametrize("ip_str", [
    "93.184.216.34",
    "1.1.1.1",
    "8.8.8.8",
    "2606:2800:220:1:248:1893:25c8:1946",
])
def test_is_blocked_ip_allows_public_unicast_addresses(ip_str):
    assert is_blocked_ip(ipaddress.ip_address(ip_str)) is False


@pytest.mark.parametrize("blocked_ip", [
    "127.0.0.1",
    "::1",
    "10.1.2.3",
    "169.254.169.254",
    "224.0.0.1",
    "0.0.0.0",
    "::ffff:169.254.169.254",
])
def test_dispatch_webhook_refuses_disallowed_destination_without_logging_url(
    blocked_ip, caplog
):
    secret_url = "https://private-target.example/secret-token-path"
    delivery = {
        "delivery_id": 101,
        "url": secret_url,
        "secret_key": "sec",
        "retry_count": 0,
        "payload": {"event_type": "register"},
    }

    with mock.patch("fetch_external.socket.getaddrinfo", return_value=[_addrinfo_for(blocked_ip, 443)]), \
            mock.patch("fetch_external.socket.socket") as mock_sock, \
            mock.patch("webhook.update_delivery_status") as mock_update:
        with caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
            dispatch_webhook(delivery)

    mock_sock.assert_not_called()
    mock_update.assert_called_once_with(
        101,
        False,
        None,
        0,
        failure_reason=FAILURE_REASON_BLOCKED_DESTINATION,
    )
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any(f"reason={FAILURE_REASON_BLOCKED_DESTINATION}" in m for m in messages)
    for m in messages:
        assert secret_url not in m
        assert "private-target.example" not in m


def test_safe_urlopen_refuses_mixed_public_and_private_dns_results():
    req = urllib.request.Request("http://dual.example/hook", method="POST", data=b"{}")
    mixed_results = [
        _addrinfo_for("93.184.216.34", 80),
        _addrinfo_for("127.0.0.1", 80),
    ]
    with mock.patch("fetch_external.socket.getaddrinfo", return_value=mixed_results), \
            mock.patch("fetch_external.socket.socket") as mock_sock:
        with pytest.raises(BlockedDestinationError):
            safe_urlopen(req, block_private_networks=True, follow_redirects=False)

    mock_sock.assert_not_called()


@pytest.mark.parametrize("bad_url", [
    "file:///etc/passwd",
    "ftp://example.com/hook",
    "http:///missing-host",
])
def test_safe_urlopen_refuses_invalid_scheme_or_missing_host(bad_url):
    req = urllib.request.Request(bad_url)
    with mock.patch("fetch_external.socket.socket") as mock_sock:
        with pytest.raises(BlockedDestinationError):
            safe_urlopen(req, block_private_networks=True, follow_redirects=False)
    mock_sock.assert_not_called()


def test_dns_rebinding_blocked_at_connect_time(caplog):
    """Pre-flight resolves to a public IP, but connect-time re-resolution
    flips to a private/loopback address; delivery must fail closed without
    opening a socket or logging the URL."""
    secret_url = "http://rebind.example/webhook?token=topsecret"
    delivery = {
        "delivery_id": 202,
        "url": secret_url,
        "secret_key": "sec",
        "retry_count": 1,
        "payload": {"event_type": "register"},
    }
    dns_responses = [
        [_addrinfo_for("93.184.216.34", 80)],
        [_addrinfo_for("127.0.0.1", 80)],
    ]

    with mock.patch("fetch_external.socket.getaddrinfo", side_effect=dns_responses) as mock_dns, \
            mock.patch("fetch_external.socket.socket") as mock_sock, \
            mock.patch("webhook.update_delivery_status") as mock_update:
        with caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
            dispatch_webhook(delivery)

    assert mock_dns.call_count == 2
    mock_sock.assert_not_called()
    mock_update.assert_called_once_with(
        202,
        False,
        None,
        1,
        failure_reason=FAILURE_REASON_BLOCKED_DESTINATION,
    )
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any(f"reason={FAILURE_REASON_BLOCKED_DESTINATION}" in m for m in messages)
    for m in messages:
        assert secret_url not in m
        assert "rebind.example" not in m


def test_dispatch_webhook_passes_ssrf_and_no_redirect_flags():
    delivery = {
        "delivery_id": 55,
        "url": "https://subscriber.example/hook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": {"event_type": "register"},
    }
    with mock.patch("webhook.safe_urlopen", return_value=FetchResult(status=200, body=b"ok")) as mock_open, \
            mock.patch("webhook.update_delivery_status"):
        dispatch_webhook(delivery)

    kwargs = mock_open.call_args.kwargs
    assert kwargs["block_private_networks"] is True
    assert kwargs["follow_redirects"] is False


@pytest.mark.parametrize("redirect_code", [301, 302, 303, 307, 308])
def test_safe_urlopen_does_not_follow_redirects_and_omits_urls_from_error(
    redirect_code, monkeypatch
):
    """A real local HTTP server returning 3xx must not be followed to its
    Location target, and RedirectNotAllowedError must not leak either URL."""
    for var in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(var, raising=False)
    target_hits = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
            if self.path == "/start":
                self.send_response(redirect_code)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/secret-target")
                self.end_headers()
            else:
                target_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"reached")

        def do_GET(self):
            target_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"reached")

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        start_url = f"http://127.0.0.1:{server.server_port}/start"
        req = urllib.request.Request(start_url, data=b"{}", method="POST")
        with pytest.raises(RedirectNotAllowedError) as exc_info:
            safe_urlopen(req, block_private_networks=False, follow_redirects=False)
    finally:
        server.shutdown()
        server.server_close()

    assert target_hits == []
    assert exc_info.value.status_code == redirect_code
    assert exc_info.value.reason == FAILURE_REASON_REDIRECT_NOT_ALLOWED
    assert start_url not in str(exc_info.value)
    assert "secret-target" not in str(exc_info.value)


def test_dispatch_webhook_treats_redirect_as_failure_with_stable_reason_and_no_url_log(caplog):
    secret_url = "https://subscriber.example/private-hook?secret=abc"
    delivery = {
        "delivery_id": 303,
        "url": secret_url,
        "secret_key": "sec",
        "retry_count": 2,
        "payload": {"event_type": "register"},
    }

    with mock.patch("webhook.safe_urlopen", side_effect=RedirectNotAllowedError(307)), \
            mock.patch("webhook.update_delivery_status") as mock_update:
        with caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
            dispatch_webhook(delivery)

    mock_update.assert_called_once_with(
        303,
        False,
        307,
        2,
        failure_reason=FAILURE_REASON_REDIRECT_NOT_ALLOWED,
    )
    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any(
        f"reason={FAILURE_REASON_REDIRECT_NOT_ALLOWED}" in m and "status=307" in m
        for m in messages
    )
    for m in messages:
        assert secret_url not in m
        assert "subscriber.example" not in m


def test_connect_validated_connects_directly_to_validated_public_ip():
    from fetch_external import _connect_validated

    fake_sock = mock.MagicMock()
    with mock.patch(
        "fetch_external.socket.getaddrinfo",
        return_value=[_addrinfo_for("93.184.216.34", 443)],
    ), mock.patch("fetch_external.socket.socket", return_value=fake_sock):
        sock = _connect_validated("subscriber.example", 443, timeout=5.0)

    assert sock is fake_sock
    fake_sock.settimeout.assert_called_once_with(5.0)
    fake_sock.connect.assert_called_once_with(("93.184.216.34", 443))
