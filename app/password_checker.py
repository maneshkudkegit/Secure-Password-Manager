"""Password strength validation module.

Rules
-----
1. Must not be empty or whitespace-only.
2. Must be at most 1 024 characters (prevent DoS via huge payloads).
3. Minimum length of 12 characters.
4. At least 1 uppercase letter.
5. At least 1 lowercase letter.
6. At least 1 digit.
7. At least 1 special character.

All rules are evaluated so that every failing rule is reported at once.
Unicode is handled safely — length is measured in *characters*, not bytes.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass, field

# Pre-compiled patterns — compiled once at module load.
_RE_UPPER = re.compile(r"[A-Z]")
_RE_LOWER = re.compile(r"[a-z]")
_RE_DIGIT = re.compile(r"\d")
_SPECIAL_CHARS = set(string.punctuation)

MAX_PASSWORD_LENGTH = 1024
MIN_PASSWORD_LENGTH = 12


@dataclass(frozen=True)
class CheckResult:
    """Immutable result of a password strength check."""

    is_strong: bool
    errors: list[str] = field(default_factory=list)


def check_password(password: str) -> CheckResult:
    """Validate *password* against strength rules.

    Returns a ``CheckResult`` with ``is_strong=True`` when all rules pass,
    otherwise ``is_strong=False`` and a list of human-readable ``errors``.
    """
    errors: list[str] = []

    # --- Guard: type safety ---------------------------------------------------
    if not isinstance(password, str):
        return CheckResult(is_strong=False, errors=["Password must be a string."])

    # --- Rule 1: empty / whitespace -------------------------------------------
    if len(password) == 0 or password.isspace():
        return CheckResult(
            is_strong=False,
            errors=["Password must not be empty or whitespace-only."],
        )

    # --- Rule 2: maximum length -----------------------------------------------
    if len(password) > MAX_PASSWORD_LENGTH:
        return CheckResult(
            is_strong=False,
            errors=[
                f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
            ],
        )

    # --- Rule 3: minimum length -----------------------------------------------
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )

    # --- Rule 4–7: character-class checks -------------------------------------
    if not _RE_UPPER.search(password):
        errors.append("Password must contain at least 1 uppercase letter.")

    if not _RE_LOWER.search(password):
        errors.append("Password must contain at least 1 lowercase letter.")

    if not _RE_DIGIT.search(password):
        errors.append("Password must contain at least 1 digit.")

    if not any(ch in _SPECIAL_CHARS for ch in password):
        errors.append("Password must contain at least 1 special character.")

    return CheckResult(is_strong=len(errors) == 0, errors=errors)
