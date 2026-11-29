"""Structured JSONL audit logging for MCP tool calls."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """Append-only JSONL logger for firewall decisions and redactions."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path else None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def log_event(
        self,
        *,
        event: str,
        tool: str | None = None,
        request_id: Any = None,
        rule: str | None = None,
        reason: str | None = None,
        redacted_rules: list[str] | None = None,
        dry_run: bool = False,
    ) -> None:
        """Write a single JSONL audit record if logging is enabled."""
        if self._path is None:
            return
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
        }
        if tool is not None:
            record["tool"] = tool
        if request_id is not None:
            record["id"] = request_id
        if rule is not None:
            record["rule"] = rule
        if reason is not None:
            record["reason"] = reason
        if redacted_rules:
            record["redacted"] = sorted(set(redacted_rules))
        if dry_run:
            record["dry_run"] = True

        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
