"""Tests for app.breach_detector."""

import hashlib
from unittest.mock import AsyncMock, patch

import pytest

from app.breach_detector import check_breach


def _build_hibp_response(password: str, count: int = 5) -> str:
    """Build a fake HIBP range response that includes the given password."""
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    suffix = sha1[5:]
    # Include some dummy lines + the real suffix.
    lines = [
        "0000000000000000000000000000000AAAA:2",
        f"{suffix}:{count}",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1",
    ]
    return "\n".join(lines)


def _build_hibp_response_clean() -> str:
    """Build a fake HIBP range response that does NOT contain the target."""
    return "0000000000000000000000000000000AAAA:2\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1"


@pytest.mark.asyncio
async def test_breached_password():
    password = "password123"
    fake_body = _build_hibp_response(password, count=42)

    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.text = fake_body
    mock_response.raise_for_status = lambda: None

    with patch("app.breach_detector.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.get.return_value = mock_response
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await check_breach(password)

    assert result["breached"] is True
    assert result["count"] == 42
    assert result["error"] is None


@pytest.mark.asyncio
async def test_clean_password():
    password = "S0m3V3ryUn1qu3P@ssword!XYZ"
    fake_body = _build_hibp_response_clean()

    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.text = fake_body
    mock_response.raise_for_status = lambda: None

    with patch("app.breach_detector.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.get.return_value = mock_response
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await check_breach(password)

    assert result["breached"] is False
    assert result["count"] == 0
    assert result["error"] is None


@pytest.mark.asyncio
async def test_timeout():
    import httpx

    with patch("app.breach_detector.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.get.side_effect = httpx.TimeoutException("timed out")
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await check_breach("anything")

    assert result["breached"] is False
    assert "timed out" in result["error"].lower()


@pytest.mark.asyncio
async def test_rate_limited():
    mock_response = AsyncMock()
    mock_response.status_code = 429
    mock_response.headers = {"Retry-After": "2"}
    mock_response.text = ""

    with patch("app.breach_detector.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.get.return_value = mock_response
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await check_breach("anything")

    assert result["breached"] is False
    assert "rate limit" in result["error"].lower()
