"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from functools import lru_cache

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings sourced from environment / .env file."""

    # Slack
    slack_webhook_url: str = ""

    # Rate limiting
    rate_limit: str = "10/minute"

    # HIBP
    hibp_timeout: float = 5.0

    # Server
    app_name: str = "Password Manager API"
    debug: bool = False

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
