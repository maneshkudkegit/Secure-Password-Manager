"""Tests for app.password_checker."""

import pytest

from app.password_checker import check_password, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH


class TestCheckPassword:
    """Strength validation tests."""

    def test_strong_password(self):
        result = check_password("Str0ng!Pass#99")
        assert result.is_strong is True
        assert result.errors == []

    def test_too_short(self):
        result = check_password("Aa1!xxxx")
        assert result.is_strong is False
        assert any("at least" in e and "12" in e for e in result.errors)

    def test_no_uppercase(self):
        result = check_password("alllowercase1!")
        assert result.is_strong is False
        assert any("uppercase" in e for e in result.errors)

    def test_no_lowercase(self):
        result = check_password("ALLUPPERCASE1!!!")
        assert result.is_strong is False
        assert any("lowercase" in e for e in result.errors)

    def test_no_digit(self):
        result = check_password("NoDigitsHere!!")
        assert result.is_strong is False
        assert any("digit" in e for e in result.errors)

    def test_no_special_char(self):
        result = check_password("NoSpecialChar1X")
        assert result.is_strong is False
        assert any("special" in e for e in result.errors)

    def test_empty_string(self):
        result = check_password("")
        assert result.is_strong is False
        assert any("empty" in e.lower() or "whitespace" in e.lower() for e in result.errors)

    def test_whitespace_only(self):
        result = check_password("            ")
        assert result.is_strong is False
        assert any("empty" in e.lower() or "whitespace" in e.lower() for e in result.errors)

    def test_exceeds_max_length(self):
        password = "A" * (MAX_PASSWORD_LENGTH + 1)
        result = check_password(password)
        assert result.is_strong is False
        assert any("exceed" in e.lower() or str(MAX_PASSWORD_LENGTH) in e for e in result.errors)

    def test_exact_min_length_valid(self):
        # Exactly 12 chars meeting all rules
        result = check_password("Abcdefgh1!xy")
        assert result.is_strong is True

    def test_unicode_characters(self):
        # Unicode chars are fine — they count as characters, not bytes.
        result = check_password("Ünïcödé1!Pässwörd")
        assert result.is_strong is True

    def test_multiple_errors(self):
        result = check_password("short")
        assert result.is_strong is False
        assert len(result.errors) >= 2  # at least "too short" + missing classes
