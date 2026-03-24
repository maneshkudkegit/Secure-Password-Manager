"""Have I Been Pwned (HIBP) breach detection using k-anonymity.

Workflow
--------
1. SHA-1 hash the password → uppercase hex digest.
2. Send the **first 5 characters** (prefix) to the HIBP Passwords API.
3. Match the remaining suffix **locally** — no full hash ever leaves the machine.

Security
--------
* The raw password is **never logged** and is discarded after hashing.
* The full SHA-1 hash is **never transmitted** or logged.
"""

from __future__ import annotations

import hashlib
import logging

import httpx

logger = logging.getLogger(__name__)

_HIBP_URL = "https://api.pwnedpasswords.com/range/{prefix}"
_DEFAULT_TIMEOUT = 5.0  # seconds


async def check_breach(
    password: str,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> dict:
    """Check whether *password* has appeared in known data breaches.

    Returns a dict with keys:
    - ``breached`` (bool): True if the password was found.
    - ``count`` (int): Number of times found (0 if not breached).
    - ``error`` (str | None): Human-readable error if the API call failed.
    """
    # --- Hash & split ----------------------------------------------------------
    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1_hex[:5]
    suffix = sha1_hex[5:]

    # Immediately drop references we no longer need.
    del password, sha1_hex

    # --- Call HIBP API ---------------------------------------------------------
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                _HIBP_URL.format(prefix=prefix),
                headers={"User-Agent": "PasswordManager/1.0"},
                timeout=timeout,
            )

        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After", "unknown")
            logger.warning("HIBP rate limited — retry after %s seconds", retry_after)
            return {
                "breached": False,
                "count": 0,
                "error": f"Rate limited by HIBP API. Retry after {retry_after}s.",
            }

        response.raise_for_status()

    except httpx.TimeoutException:
        logger.error("HIBP request timed out after %s seconds", timeout)
        return {
            "breached": False,
            "count": 0,
            "error": "HIBP API timed out. Please try again later.",
        }
    except httpx.HTTPStatusError as exc:
        logger.error("HIBP HTTP error: %s", exc.response.status_code)
        return {
            "breached": False,
            "count": 0,
            "error": f"HIBP API error (HTTP {exc.response.status_code}).",
        }
    except httpx.HTTPError as exc:
        logger.error("HIBP connection error: %s", exc)
        return {
            "breached": False,
            "count": 0,
            "error": "Could not connect to HIBP API.",
        }

    # --- Local suffix matching -------------------------------------------------
    for line in response.text.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0] == suffix:
            count = int(parts[1])
            logger.info("Password found in %d breaches (prefix=%s)", count, prefix)
            return {"breached": True, "count": count, "error": None}

    return {"breached": False, "count": 0, "error": None}
