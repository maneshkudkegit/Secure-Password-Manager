"""FastAPI application — Secure Password Management API.

Endpoints
---------
POST /check-password     Check strength + breach status
POST /generate-password  Generate a secure password
POST /send-to-slack      Send a password to Slack via webhook

Security
--------
* Passwords are **never** stored, cached, or logged.
* Rate limiting is applied per-IP to prevent abuse.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.breach_detector import check_breach
from app.config import get_settings
from app.models import (
    PasswordCheckRequest,
    PasswordCheckResponse,
    PasswordGenerateRequest,
    PasswordGenerateResponse,
    SlackSendRequest,
    SlackSendResponse,
)
from app.password_checker import check_password
from app.password_generator import generate_password
from app.slack_notifier import send_to_slack

# ── Logging (no sensitive data) ──────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

# ── Rate limiter ─────────────────────────────────────────────────────────────

limiter = Limiter(key_func=get_remote_address)

# ── App ──────────────────────────────────────────────────────────────────────

_STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="Secure Password Manager",
    description=(
        "Check password strength, detect breaches via HIBP, generate secure "
        "passwords, and send them to Slack."
    ),
    version="1.0.0",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve static assets (CSS, JS, images, etc.)
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


# ── Endpoints ────────────────────────────────────────────────────────────────


@app.post(
    "/check-password",
    response_model=PasswordCheckResponse,
    summary="Check password strength & breach status",
)
@limiter.limit("10/minute")
async def api_check_password(
    request: Request,
    body: PasswordCheckRequest,
):
    """Validate a password against strength rules and check HIBP for breaches."""
    logger.info("POST /check-password — checking password strength")

    result = check_password(body.password)

    # Only hit HIBP if the password passes basic strength checks.
    breach_info = None
    if result.is_strong:
        settings = get_settings()
        breach_info = await check_breach(
            body.password,
            timeout=settings.hibp_timeout,
        )

    return PasswordCheckResponse(
        is_strong=result.is_strong,
        errors=result.errors,
        breach=breach_info,
    )


@app.post(
    "/generate-password",
    response_model=PasswordGenerateResponse,
    summary="Generate a secure password",
)
@limiter.limit("10/minute")
async def api_generate_password(
    request: Request,
    body: PasswordGenerateRequest,
):
    """Generate a cryptographically secure random password."""
    logger.info(
        "POST /generate-password — length=%d no_symbols=%s",
        body.length,
        body.no_symbols,
    )

    password = generate_password(length=body.length, no_symbols=body.no_symbols)

    return PasswordGenerateResponse(password=password, length=len(password))


@app.post(
    "/send-to-slack",
    response_model=SlackSendResponse,
    summary="Send a password to Slack",
)
@limiter.limit("5/minute")
async def api_send_to_slack(
    request: Request,
    body: SlackSendRequest,
):
    """Send a password to a Slack channel via incoming webhook."""
    logger.info("POST /send-to-slack — sending password to Slack")

    settings = get_settings()
    result = await send_to_slack(body.password, settings.slack_webhook_url)

    return SlackSendResponse(**result)


# ── Health ───────────────────────────────────────────────────────────────────


@app.get("/health", tags=["ops"])
async def health():
    """Simple health-check endpoint."""
    return {"status": "ok"}


# ── Root page ────────────────────────────────────────────────────────────────


@app.get("/", include_in_schema=False)
async def root():
    """Serve the single-page web UI."""
    return FileResponse(str(_STATIC_DIR / "index.html"), media_type="text/html")
