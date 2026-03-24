"""Cryptographically secure password generator.

Uses the ``secrets`` module (CSPRNG) so output is suitable for
security-sensitive applications.
"""

from __future__ import annotations

import secrets
import string

_UPPER = string.ascii_uppercase
_LOWER = string.ascii_lowercase
_DIGITS = string.digits
_SYMBOLS = string.punctuation

DEFAULT_LENGTH = 16
MIN_LENGTH = 12
MAX_LENGTH = 128


def generate_password(
    length: int = DEFAULT_LENGTH,
    *,
    no_symbols: bool = False,
) -> str:
    """Generate a random password of *length* characters.

    Parameters
    ----------
    length:
        Desired password length (clamped to [MIN_LENGTH, MAX_LENGTH]).
    no_symbols:
        If ``True``, exclude special characters from the pool.

    Guarantees
    ----------
    The returned password always contains **at least one** character from every
    enabled character class (uppercase, lowercase, digit, and — unless
    *no_symbols* — symbol).
    """
    length = max(MIN_LENGTH, min(length, MAX_LENGTH))

    # Build per-class pools and guarantee list.
    pools: list[str] = [_UPPER, _LOWER, _DIGITS]
    if not no_symbols:
        pools.append(_SYMBOLS)

    # Guarantee at least one character from each class.
    guaranteed = [secrets.choice(pool) for pool in pools]

    # Build the full allowed-character pool (no bias — uniform distribution).
    full_pool = "".join(pools)

    # Fill the rest randomly.
    remaining = length - len(guaranteed)
    rest = [secrets.choice(full_pool) for _ in range(remaining)]

    # Combine and shuffle (Fisher-Yates via secrets).
    chars = guaranteed + rest
    # secrets doesn't have shuffle, so use a classic Knuth shuffle with
    # secrets.randbelow for each swap.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)
