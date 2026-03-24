"""Tests for app.slack_notifier."""

from unittest.mock import AsyncMock, patch

import pytest

from app.slack_notifier import send_to_slack


FAKE_WEBHOOK = "https://hooks.slack.com/services/T00/B00/XXXXX"


@pytest.mark.asyncio
async def test_send_success():
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.text = "ok"

    with patch("app.slack_notifier.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.post.return_value = mock_response
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await send_to_slack("secret", FAKE_WEBHOOK)

    assert result["success"] is True
    assert result["error"] is None


@pytest.mark.asyncio
async def test_send_failure():
    mock_response = AsyncMock()
    mock_response.status_code = 500
    mock_response.text = "server_error"

    with patch("app.slack_notifier.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.post.return_value = mock_response
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await send_to_slack("secret", FAKE_WEBHOOK)

    assert result["success"] is False
    assert "500" in result["error"]


@pytest.mark.asyncio
async def test_missing_webhook_url():
    result = await send_to_slack("secret", "")
    assert result["success"] is False
    assert "not configured" in result["error"].lower()


@pytest.mark.asyncio
async def test_connection_error():
    import httpx

    with patch("app.slack_notifier.httpx.AsyncClient") as MockClient:
        instance = AsyncMock()
        instance.post.side_effect = httpx.ConnectError("fail")
        instance.__aenter__ = AsyncMock(return_value=instance)
        instance.__aexit__ = AsyncMock(return_value=False)
        MockClient.return_value = instance

        result = await send_to_slack("secret", FAKE_WEBHOOK)

    assert result["success"] is False
    assert "connect" in result["error"].lower()
