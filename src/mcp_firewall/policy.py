"""Policy loading, validation, and tool-call evaluation."""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ArgRule:
    """Regex rule applied to serialized tool arguments."""

    name: str
    tools: tuple[str, ...]
    pattern: re.Pattern[str]
    message: str


@dataclass(frozen=True)
class Decision:
    """Result of evaluating a tool call against the firewall policy."""

    allowed: bool
    rule: str
    reason: str


@dataclass(frozen=True)
class Policy:
    """Firewall policy configuration."""

    default_action: str = "allow"
    allow_tools: tuple[str, ...] = ()
    deny_tools: tuple[str, ...] = ()
    redact_secrets: bool = True
    redact_arguments: bool = False
    arg_rules: tuple[ArgRule, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        """Validate and construct a Policy from a parsed JSON dictionary."""
        if not isinstance(data, dict):
            raise ValueError("Policy root must be a JSON object")

        default_action = data.get("default_action", "allow")
        if default_action not in ("allow", "deny"):
            raise ValueError("default_action must be 'allow' or 'deny'")

        allow_tools = _str_tuple(data.get("allow_tools", []), "allow_tools")
        deny_tools = _str_tuple(data.get("deny_tools", []), "deny_tools")
        redact_secrets = bool(data.get("redact_secrets", True))
        redact_arguments = bool(data.get("redact_arguments", False))

        raw_rules = data.get("arg_rules", [])
        if not isinstance(raw_rules, list):
            raise ValueError("arg_rules must be a list")

        arg_rules: list[ArgRule] = []
        for idx, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise ValueError(f"arg_rules[{idx}] must be an object")
            name = str(item.get("name") or f"arg_rule_{idx}")
            tools = _str_tuple(item.get("tools", ["*"]), f"arg_rules[{idx}].tools")
            raw_pattern = item.get("pattern")
            if not isinstance(raw_pattern, str) or not raw_pattern:
                raise ValueError(f"arg_rules[{idx}].pattern must be a non-empty string")
            try:
                compiled = re.compile(raw_pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex in arg_rules[{idx}].pattern: {exc}") from exc
            message = str(item.get("message") or f"Matched blocked argument rule '{name}'")
            arg_rules.append(ArgRule(name=name, tools=tools, pattern=compiled, message=message))

        return cls(
            default_action=default_action,
            allow_tools=allow_tools,
            deny_tools=deny_tools,
            redact_secrets=redact_secrets,
            redact_arguments=redact_arguments,
            arg_rules=tuple(arg_rules),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        """Load and validate a Policy from a JSON file."""
        content = Path(path).read_text(encoding="utf-8")
        return cls.from_dict(json.loads(content))

    def evaluate_tool_call(self, tool_name: str, arguments: Any) -> Decision:
        """Evaluate whether a tools/call invocation is permitted."""
        for pattern in self.deny_tools:
            if fnmatch.fnmatch(tool_name, pattern):
                return Decision(
                    allowed=False,
                    rule=f"deny_tools:{pattern}",
                    reason=f"Tool '{tool_name}' is blocked by deny rule '{pattern}'",
                )

        if self.default_action == "deny":
            if not any(fnmatch.fnmatch(tool_name, p) for p in self.allow_tools):
                return Decision(
                    allowed=False,
                    rule="default_deny",
                    reason=f"Tool '{tool_name}' is not in allow_tools",
                )

        serialized_args = _flatten_strings(arguments)
        for rule in self.arg_rules:
            if any(fnmatch.fnmatch(tool_name, t) for t in rule.tools):
                if rule.pattern.search(serialized_args):
                    return Decision(
                        allowed=False,
                        rule=f"arg_rule:{rule.name}",
                        reason=rule.message,
                    )

        return Decision(allowed=True, rule="allowed", reason="Permitted by policy")


def _str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ValueError(f"{field_name} must be a list of strings")
    return tuple(raw)


def _flatten_strings(value: Any) -> str:
    """Collect string values from nested JSON arguments for rule matching."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(_flatten_strings(item) for item in value)
    if isinstance(value, dict):
        return "\n".join(_flatten_strings(v) for v in value.values())
    return str(value)
