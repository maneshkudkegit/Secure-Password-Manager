"""Tests for app.password_generator."""

import string

from app.password_generator import generate_password, MIN_LENGTH, MAX_LENGTH


class TestGeneratePassword:
    """Password generation tests."""

    def test_default_length(self):
        pw = generate_password()
        assert len(pw) == 16

    def test_custom_length(self):
        pw = generate_password(length=24)
        assert len(pw) == 24

    def test_min_clamp(self):
        pw = generate_password(length=4)
        assert len(pw) == MIN_LENGTH

    def test_max_clamp(self):
        pw = generate_password(length=999)
        assert len(pw) == MAX_LENGTH

    def test_contains_uppercase(self):
        pw = generate_password()
        assert any(c in string.ascii_uppercase for c in pw)

    def test_contains_lowercase(self):
        pw = generate_password()
        assert any(c in string.ascii_lowercase for c in pw)

    def test_contains_digit(self):
        pw = generate_password()
        assert any(c in string.digits for c in pw)

    def test_contains_symbol(self):
        pw = generate_password()
        assert any(c in string.punctuation for c in pw)

    def test_no_symbols_flag(self):
        pw = generate_password(no_symbols=True)
        assert all(c not in string.punctuation for c in pw)
        # Still has other classes
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.digits for c in pw)

    def test_uniqueness(self):
        """Two consecutive calls should almost certainly produce different passwords."""
        a = generate_password()
        b = generate_password()
        assert a != b

    def test_guarantees_hold_at_min_length(self):
        """Even at minimum length we get all required character classes."""
        pw = generate_password(length=MIN_LENGTH)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in string.punctuation for c in pw)
