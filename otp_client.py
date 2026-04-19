"""Thin Python client for the OTP Service HTTP API.

Usage:
    from otp_client import OTPClient

    client = OTPClient(api_key="YOUR_API_KEY", base_url="https://otp.example.com")
    resp = client.send_otp("+218911234567", channel="sms")
    client.verify_otp("+218911234567", resp["result"]["otp_code"])
"""
from __future__ import annotations

from typing import Any, Optional

import requests


class OTPClientError(Exception):
    def __init__(self, status: int, payload: Any):
        super().__init__(f"OTP API error {status}: {payload}")
        self.status = status
        self.payload = payload


class OTPClient:
    def __init__(self, api_key: str, base_url: str, timeout: int = 15) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def _request(self, method: str, path: str, **kwargs: Any) -> dict:
        url = f"{self.base_url}{path}"
        response = requests.request(
            method, url, headers=self._headers(), timeout=self.timeout, **kwargs
        )
        try:
            payload = response.json()
        except ValueError:
            payload = {"raw": response.text}
        if not response.ok:
            raise OTPClientError(response.status_code, payload)
        return payload

    def send_otp(
        self,
        phone: str,
        *,
        channel: str = "push",
        language: str = "en",
        reference_id: Optional[str] = None,
        otp_code: Optional[str] = None,
        message: Optional[str] = None,
        email: Optional[str] = None,
        expires_in: Optional[int] = None,
    ) -> dict:
        body = {
            "phone_number": phone,
            "delivery_channel": channel,
            "language": language,
        }
        if reference_id is not None:
            body["reference_id"] = reference_id
        if otp_code is not None:
            body["otp_code"] = otp_code
        if message is not None:
            body["message"] = message
        if email is not None:
            body["email"] = email
        if expires_in is not None:
            body["expires_in"] = expires_in
        return self._request("POST", "/api/v1/otp/send", json=body)

    def verify_otp(
        self,
        phone: str,
        code: str,
        *,
        reference_id: Optional[str] = None,
    ) -> dict:
        body = {"phone_number": phone, "otp_code": code}
        if reference_id is not None:
            body["reference_id"] = reference_id
        return self._request("POST", "/api/v1/otp/verify", json=body)

    def get_status(self, reference_id: str) -> dict:
        return self._request("GET", f"/api/v1/otp/status/{reference_id}")

    def schedule_otp(
        self,
        phone: str,
        scheduled_at_iso: str,
        *,
        channel: str = "push",
        language: str = "en",
        reference_id: Optional[str] = None,
    ) -> dict:
        body = {
            "phone_number": phone,
            "scheduled_at": scheduled_at_iso,
            "delivery_channel": channel,
            "language": language,
        }
        if reference_id is not None:
            body["reference_id"] = reference_id
        return self._request("POST", "/api/v1/otp/schedule", json=body)

    def cancel_scheduled(self, entry_id: int) -> dict:
        return self._request("DELETE", f"/api/v1/otp/schedule/{entry_id}")

    def usage(self) -> dict:
        return self._request("GET", "/api/v1/usage")
