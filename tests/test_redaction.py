"""Tests for reusable artifact redaction helpers."""
from __future__ import annotations

from skillopt.utils.redaction import REDACTED, redact_secrets


def test_redact_secrets_recurses_keys_and_strings() -> None:
    payload = {
        "api_key": "sk-1234567890abcdef",
        "nested": {
            "client_secret": "very-secret-value",
            "message": "Authorization: Bearer abcdefghijklmnop",
        },
        "items": [{"access_token": "ghp_abcdefghijklmnopqrstuvwxyz"}],
    }

    redacted = redact_secrets(payload)

    assert redacted["api_key"] == REDACTED
    assert redacted["nested"]["client_secret"] == REDACTED
    assert REDACTED in redacted["nested"]["message"]
    assert redacted["items"][0]["access_token"] == REDACTED
