import pytest
import responses

from safwatech_otp import OTPClient


BASE = "https://otp.test"


@pytest.fixture
def client() -> OTPClient:
    return OTPClient(api_key="sk_test_x", base_url=BASE, timeout=5)


@pytest.fixture
def mock_http():
    with responses.RequestsMock() as rsps:
        yield rsps
