from __future__ import annotations

from mcp_firewall.redact import redact_text, redact_value


def test_redact_known_tokens() -> None:
    sample = (
        "anthropic=sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456 "
        "gh=ghp_1234567890abcdef1234567890abcdef "
        "aws=AKIAIOSFODNN7EXAMPLE"
    )
    redacted, rules = redact_text(sample)
    assert "[REDACTED:ANTHROPIC_KEY]" in redacted
    assert "[REDACTED:GITHUB_TOKEN]" in redacted
    assert "[REDACTED:AWS_ACCESS_KEY]" in redacted
    assert "sk-ant-" not in redacted
    assert "ghp_" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert set(rules) == {"ANTHROPIC_KEY", "GITHUB_TOKEN", "AWS_ACCESS_KEY"}


def test_redact_nested_json_payload() -> None:
    payload = {
        "content": [
            {"type": "text", "text": "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop"},
            {"type": "text", "text": "safe text"},
        ],
        "count": 2,
    }
    redacted, rules = redact_value(payload)
    assert "OPENAI_KEY" in rules
    assert "sk-proj-" not in redacted["content"][0]["text"]
    assert redacted["content"][1]["text"] == "safe text"
    assert redacted["count"] == 2
