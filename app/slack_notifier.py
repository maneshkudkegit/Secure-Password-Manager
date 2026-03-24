"""Slack webhook integration.

Security
--------
* The webhook URL must be provided via ``SLACK_WEBHOOK_URL`` env var.
* The plaintext password is **never** logged — only success/failure status.
"""

from __future__ import annotations

import logging

import httpx

logger = logging.getLogger(__name__)


async def send_to_slack(
    password: str,
    webhook_url: str,
    *,
    timeout: float = 10.0,
) -> dict:
    """Send *password* to a Slack channel via incoming webhook.

    Returns a dict with:
    - ``success`` (bool)
    - ``error`` (str | None)
    """
    if not webhook_url:
        return {"success": False, "error": "Slack webhook URL is not configured."}

    payload = {"text": f"🔐 Your generated password: `{password}`"}

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                webhook_url,
                json=payload,
                timeout=timeout,
            )

        if response.status_code == 200 and response.text == "ok":
            logger.info("Password sent to Slack successfully.")
            return {"success": True, "error": None}

        logger.error(
            "Slack webhook returned HTTP %s: %s",
            response.status_code,
            response.text[:200],  # truncate for safety
        )
        return {
            "success": False,
            "error": f"Slack returned HTTP {response.status_code}.",
        }

    except httpx.TimeoutException:
        logger.error("Slack webhook timed out after %ss", timeout)
        return {"success": False, "error": "Slack webhook request timed out."}
    except httpx.HTTPError as exc:
        logger.error("Slack webhook error: %s", type(exc).__name__)
        return {"success": False, "error": "Could not connect to Slack."}
