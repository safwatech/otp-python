"""HTTP surface tests — every public method round-trips through `responses`."""
from __future__ import annotations

import responses

from safwatech_otp import OTPClient, OTPClientError

BASE = "https://otp.test"


def _ok(result):
    return {"status": "success", "result": result}


# --- constructor + auth header ----------------------------------------------- #

def test_constructor_requires_credentials():
    import pytest

    with pytest.raises(ValueError):
        OTPClient(api_key="", base_url=BASE)
    with pytest.raises(ValueError):
        OTPClient(api_key="k", base_url="")


def test_trailing_slash_in_base_url_is_stripped():
    c = OTPClient(api_key="k", base_url=BASE + "/")
    assert c.base_url == BASE


def test_authorization_header_sent(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/otp/send", json=_ok({"sent": True}))
    client.send_otp("+218911234567")
    assert mock_http.calls[0].request.headers["Authorization"] == "Bearer sk_test_x"
    assert "safwatech-otp-python" in mock_http.calls[0].request.headers["User-Agent"]


# --- OTP --------------------------------------------------------------------- #

def test_send_otp_body(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/otp/send", json=_ok({"reference_id": "r"}))
    client.send_otp(
        "+218911234567",
        channel="sms",
        language="ar",
        reference_id="r",
        otp_code="123456",
        message="hi $otp_code",
        email="x@y.z",
        expires_in=300,
    )
    body = mock_http.calls[0].request.body
    import json as _json
    body_obj = _json.loads(body)
    assert body_obj == {
        "phone_number": "+218911234567",
        "delivery_channel": "sms",
        "language": "ar",
        "reference_id": "r",
        "otp_code": "123456",
        "message": "hi $otp_code",
        "email": "x@y.z",
        "expires_in": 300,
    }


def test_send_otp_omits_unset_optionals(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/otp/send", json=_ok({}))
    client.send_otp("+218911234567")
    import json as _json
    body_obj = _json.loads(mock_http.calls[0].request.body)
    # only the three required-ish keys
    assert set(body_obj.keys()) == {"phone_number", "delivery_channel", "language"}


def test_verify_otp(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/otp/verify", json=_ok({"verified": True}))
    out = client.verify_otp("+218911234567", "123456", reference_id="r")
    assert out["result"]["verified"] is True


def test_get_status(client, mock_http):
    mock_http.add(responses.GET, f"{BASE}/api/v1/otp/status/abc", json=_ok({"status": "verified"}))
    out = client.get_status("abc")
    assert out["result"]["status"] == "verified"


def test_usage(client, mock_http):
    mock_http.add(responses.GET, f"{BASE}/api/v1/usage", json=_ok({"month": "2026-05", "sent": 12}))
    assert client.usage()["result"]["sent"] == 12


# --- Scheduled --------------------------------------------------------------- #

def test_schedule_and_cancel(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/otp/schedule", json=_ok({"id": 7}))
    mock_http.add(responses.DELETE, f"{BASE}/api/v1/otp/schedule/7", json=_ok({"cancelled": True}))
    assert client.schedule_otp("+218911234567", "2026-06-01T12:00:00Z")["result"]["id"] == 7
    assert client.cancel_scheduled(7)["result"]["cancelled"] is True


def test_list_scheduled_pagination(client, mock_http):
    mock_http.add(
        responses.GET,
        f"{BASE}/api/v1/otp/schedule",
        json=_ok({"items": [{"id": 1}, {"id": 2}], "total": 2, "page": 1, "page_size": 25}),
    )
    out = client.list_scheduled(status="pending", page=1, page_size=25)
    assert out["result"]["total"] == 2
    qs = mock_http.calls[0].request.url
    assert "status=pending" in qs and "page=1" in qs and "page_size=25" in qs


# --- TOTP -------------------------------------------------------------------- #

def test_totp_full_surface(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/totp/enroll", json=_ok({"secret": "S"}))
    mock_http.add(responses.POST, f"{BASE}/api/v1/totp/verify", json=_ok({"valid": True}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/totp/status/%2B218911234567", json=_ok({"enrolled": True}))
    mock_http.add(responses.DELETE, f"{BASE}/api/v1/totp/enrollment/%2B218911234567", json=_ok({"removed": True}))
    mock_http.add(responses.POST, f"{BASE}/api/v1/totp/backup-codes", json=_ok({"codes": ["a"] * 10, "count": 10}))

    assert client.enroll_totp("+218911234567")["result"]["secret"] == "S"
    assert client.verify_totp("+218911234567", "123456")["result"]["valid"] is True
    # status/unenroll path encodes phone with + → %2B (we registered with %2B above)
    assert client.totp_status("%2B218911234567")["result"]["enrolled"] is True
    assert client.unenroll_totp("%2B218911234567")["result"]["removed"] is True
    assert client.generate_backup_codes("+218911234567")["result"]["count"] == 10


# --- Magic links + waiter --------------------------------------------------- #

def test_magic_link_send_get_cancel(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/magic-link/send", json=_ok({"request_id": "m1"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/magic-link/m1", json=_ok({"status": "pending"}))
    mock_http.add(responses.DELETE, f"{BASE}/api/v1/magic-link/m1", json=_ok({"cancelled": True}))
    assert client.send_magic_link("x@y.z", redirect_url="https://a.b", ttl_seconds=600)["result"]["request_id"] == "m1"
    assert client.get_magic_link("m1")["result"]["status"] == "pending"
    assert client.cancel_magic_link("m1")["result"]["cancelled"] is True


def test_wait_for_magic_link_polls_until_terminal(client, mock_http, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr("safwatech_otp.client.time.sleep", lambda s: sleeps.append(s))

    mock_http.add(responses.GET, f"{BASE}/api/v1/magic-link/m1", json=_ok({"status": "pending"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/magic-link/m1", json=_ok({"status": "pending"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/magic-link/m1", json=_ok({"status": "consumed"}))

    out = client.wait_for_magic_link("m1", timeout=10, poll_interval=0.5)
    assert out["result"]["status"] == "consumed"
    assert len(mock_http.calls) == 3
    assert sleeps == [0.5, 0.5]


def test_wait_for_magic_link_times_out(client, mock_http, monkeypatch):
    monkeypatch.setattr("safwatech_otp.client.time.sleep", lambda s: None)
    # monotonic advances by 100 every call → timeout=1 trips immediately
    times = iter([0, 100, 200, 300])
    monkeypatch.setattr("safwatech_otp.client.time.monotonic", lambda: next(times))

    mock_http.add(responses.GET, f"{BASE}/api/v1/magic-link/m1", json=_ok({"status": "pending"}))
    out = client.wait_for_magic_link("m1", timeout=1, poll_interval=0.01)
    assert out["result"]["status"] == "pending"


# --- WebAuthn ---------------------------------------------------------------- #

def test_webauthn_register_authenticate(client, mock_http):
    mock_http.add(responses.POST, f"{BASE}/api/v1/webauthn/register", json=_ok({"request_id": "w1"}))
    mock_http.add(responses.POST, f"{BASE}/api/v1/webauthn/authenticate", json=_ok({"request_id": "w2"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/webauthn/w1", json=_ok({"status": "completed"}))
    mock_http.add(responses.DELETE, f"{BASE}/api/v1/webauthn/w1", json=_ok({"cancelled": True}))
    assert client.webauthn_register("x@y.z")["result"]["request_id"] == "w1"
    assert client.webauthn_authenticate("x@y.z")["result"]["request_id"] == "w2"
    assert client.get_webauthn("w1")["result"]["status"] == "completed"
    assert client.cancel_webauthn("w1")["result"]["cancelled"] is True


def test_wait_for_webauthn(client, mock_http, monkeypatch):
    monkeypatch.setattr("safwatech_otp.client.time.sleep", lambda s: None)
    mock_http.add(responses.GET, f"{BASE}/api/v1/webauthn/w1", json=_ok({"status": "pending"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/webauthn/w1", json=_ok({"status": "completed"}))
    out = client.wait_for_webauthn("w1", timeout=10, poll_interval=0.1)
    assert out["result"]["status"] == "completed"


# --- Silent auth ------------------------------------------------------------- #

def test_auth_request_and_wait(client, mock_http, monkeypatch):
    monkeypatch.setattr("safwatech_otp.client.time.sleep", lambda s: None)
    mock_http.add(responses.POST, f"{BASE}/api/v1/auth/request", json=_ok({"request_id": "a1", "status": "pending"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/auth/request/a1", json=_ok({"status": "pending"}))
    mock_http.add(responses.GET, f"{BASE}/api/v1/auth/request/a1", json=_ok({"status": "approved"}))
    mock_http.add(responses.DELETE, f"{BASE}/api/v1/auth/request/a1", json=_ok({"cancelled": True}))

    assert client.request_auth("+218911234567", allow_silent=True)["result"]["request_id"] == "a1"
    out = client.wait_for_auth("a1", timeout=10, poll_interval=0.1)
    assert out["result"]["status"] == "approved"
    assert client.cancel_auth_request("a1")["result"]["cancelled"] is True


# --- Error envelope ---------------------------------------------------------- #

def test_error_envelope_raises(client, mock_http):
    mock_http.add(
        responses.POST,
        f"{BASE}/api/v1/otp/send",
        json={"detail": "invalid_phone_number"},
        status=422,
    )
    import pytest

    with pytest.raises(OTPClientError) as exc_info:
        client.send_otp("not-a-phone")
    err = exc_info.value
    assert err.status == 422
    assert err.payload == {"detail": "invalid_phone_number"}
    assert err.retry_after is None


def test_rate_limit_carries_retry_after(client, mock_http):
    mock_http.add(
        responses.POST,
        f"{BASE}/api/v1/otp/send",
        json={"detail": "rate_limit_exceeded"},
        status=429,
        headers={"Retry-After": "42"},
    )
    import pytest

    with pytest.raises(OTPClientError) as exc_info:
        client.send_otp("+218911234567")
    assert exc_info.value.status == 429
    assert exc_info.value.retry_after == 42


def test_non_json_error_response_falls_back(client, mock_http):
    mock_http.add(
        responses.POST,
        f"{BASE}/api/v1/otp/send",
        body="<html>oops</html>",
        status=500,
    )
    import pytest

    with pytest.raises(OTPClientError) as exc_info:
        client.send_otp("+218911234567")
    assert exc_info.value.payload == {"raw": "<html>oops</html>"}
