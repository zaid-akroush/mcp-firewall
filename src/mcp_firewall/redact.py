"""Secret scanning and recursive redaction for MCP payloads."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SecretPattern:
    """Named regex pattern for detecting sensitive credentials."""

    name: str
    pattern: re.Pattern[str]


DEFAULT_SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("ANTHROPIC_KEY", re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}")),
    SecretPattern("OPENAI_KEY", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    SecretPattern("GITHUB_TOKEN", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    SecretPattern("GITHUB_PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    SecretPattern("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    SecretPattern("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    SecretPattern(
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
        ),
    ),
    SecretPattern(
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{20,}"),
    ),
    SecretPattern(
        "ASSIGNED_SECRET",
        re.compile(
            r"(?i)\b(?:api_key|apikey|secret_key|access_token|auth_token|password|passwd)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9._\-+/=]{8,}['\"]?"
        ),
    ),
)


def redact_text(
    text: str,
    patterns: tuple[SecretPattern, ...] = DEFAULT_SECRET_PATTERNS,
) -> tuple[str, list[str]]:
    """Redact matching secrets in a string and return (redacted_text, matched_rule_names)."""
    matched: list[str] = []
    current = text
    for spec in patterns:
        if spec.pattern.search(current):
            matched.append(spec.name)
            current = spec.pattern.sub(f"[REDACTED:{spec.name}]", current)
    return current, matched


def redact_value(
    value: Any,
    patterns: tuple[SecretPattern, ...] = DEFAULT_SECRET_PATTERNS,
) -> tuple[Any, list[str]]:
    """Recursively redact secrets inside JSON-compatible values."""
    if isinstance(value, str):
        return redact_text(value, patterns)
    if isinstance(value, list):
        all_matches: list[str] = []
        out_list = []
        for item in value:
            redacted_item, matches = redact_value(item, patterns)
            out_list.append(redacted_item)
            all_matches.extend(matches)
        return out_list, all_matches
    if isinstance(value, dict):
        all_matches = []
        out_dict = {}
        for k, v in value.items():
            redacted_v, matches = redact_value(v, patterns)
            out_dict[k] = redacted_v
            all_matches.extend(matches)
        return out_dict, all_matches
    return value, []
