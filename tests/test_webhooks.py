"""Webhook signature verification."""
from __future__ import annotations

import hashlib
import hmac
import time

from safwatech_otp import verify_webhook


SECRET = "topsecret"


def _sign(ts: int, body: bytes) -> str:
    return hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()


def test_valid_signature_passes():
    body = b'{"event":"otp.sent"}'
    ts = int(time.time())
    sig = f"v1={_sign(ts, body)}"
    assert verify_webhook(body, SECRET, sig, str(ts)) is True


def test_string_body_accepted():
    body = '{"event":"otp.sent"}'
    ts = int(time.time())
    sig = f"v1={_sign(ts, body.encode())}"
    assert verify_webhook(body, SECRET, sig, str(ts)) is True


def test_stale_timestamp_rejected():
    body = b'{}'
    ts = int(time.time()) - 10_000
    sig = f"v1={_sign(ts, body)}"
    assert verify_webhook(body, SECRET, sig, str(ts)) is False


def test_tampered_body_rejected():
    body = b'{"event":"otp.sent"}'
    ts = int(time.time())
    sig = f"v1={_sign(ts, body)}"
    assert verify_webhook(b'{"event":"otp.failed"}', SECRET, sig, str(ts)) is False


def test_missing_v1_segment_rejected():
    body = b'{}'
    ts = int(time.time())
    # legacy single-hex value without "v1=" prefix
    assert verify_webhook(body, SECRET, _sign(ts, body), str(ts)) is False


def test_bad_timestamp_header_rejected():
    assert verify_webhook(b'{}', SECRET, "v1=deadbeef", "not-a-number") is False
    assert verify_webhook(b'{}', SECRET, "v1=deadbeef", "") is False


def test_extra_signature_parts_tolerated():
    body = b'{}'
    ts = int(time.time())
    sig = f"v0=legacy, v1={_sign(ts, body)}"
    assert verify_webhook(body, SECRET, sig, str(ts)) is True
