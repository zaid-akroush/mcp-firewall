"""Stdio JSON-RPC 2.0 security proxy for MCP servers."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import IO, Any

from mcp_firewall.audit import AuditLogger
from mcp_firewall.policy import Policy
from mcp_firewall.redact import redact_value

BLOCKED_ERROR_CODE = -32001


class MCPFirewall:
    """Inspects and filters JSON-RPC 2.0 messages between an MCP client and server."""

    def __init__(
        self,
        policy: Policy,
        audit: AuditLogger | None = None,
        *,
        dry_run: bool = False,
    ) -> None:
        self.policy = policy
        self.audit = audit or AuditLogger()
        self.dry_run = dry_run
        self._lock = threading.Lock()
        self._pending_calls: dict[str, str] = {}

    def process_client_line(self, raw_line: str) -> tuple[str | None, str | None]:
        """Inspect one client JSON-RPC line.

        Returns (to_upstream_line, immediate_client_response_line).
        """
        stripped = raw_line.strip()
        if not stripped:
            return None, None

        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            return raw_line, None

        if isinstance(msg, list):
            # Batches would smuggle tools/call past these checks (MCP 2025-06-18 dropped them).
            self.audit.log_event(
                event="deny",
                tool=None,
                request_id=None,
                rule="batch",
                reason="JSON-RPC batch rejected",
                dry_run=self.dry_run,
            )
            if self.dry_run:
                return raw_line, None
            error_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": BLOCKED_ERROR_CODE,
                    "message": "Blocked by mcp-firewall: JSON-RPC batches are not allowed",
                },
            }
            return None, json.dumps(error_resp) + "\n"

        if not isinstance(msg, dict) or msg.get("method") != "tools/call":
            return raw_line, None

        params = msg.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments", {})
        req_id = msg.get("id")

        decision = self.policy.evaluate_tool_call(tool_name, arguments)
        if not decision.allowed:
            self.audit.log_event(
                event="deny",
                tool=tool_name,
                request_id=req_id,
                rule=decision.rule,
                reason=decision.reason,
                dry_run=self.dry_run,
            )
            if not self.dry_run:
                if req_id is None:
                    return None, None
                error_resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": BLOCKED_ERROR_CODE,
                        "message": f"Blocked by mcp-firewall ({decision.rule}): {decision.reason}",
                    },
                }
                return None, json.dumps(error_resp, ensure_ascii=False) + "\n"

        redacted_rules: list[str] = []
        if self.policy.redact_arguments and "arguments" in params:
            new_args, redacted_rules = redact_value(arguments)
            if redacted_rules:
                msg["params"]["arguments"] = new_args

        if req_id is not None:
            with self._lock:
                self._pending_calls[_id_key(req_id)] = tool_name

        self.audit.log_event(
            event="allow",
            tool=tool_name,
            request_id=req_id,
            rule=decision.rule,
            redacted_rules=redacted_rules,
            dry_run=self.dry_run,
        )
        if redacted_rules:
            return json.dumps(msg, ensure_ascii=False) + "\n", None
        return raw_line, None

    def process_upstream_line(self, raw_line: str) -> str | None:
        """Inspect and optionally redact one upstream JSON-RPC line."""
        stripped = raw_line.strip()
        if not stripped:
            return None

        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            return raw_line

        if not isinstance(msg, dict) or "id" not in msg:
            return raw_line

        req_id = msg.get("id")
        with self._lock:
            tool_name = self._pending_calls.pop(_id_key(req_id), None)

        if not self.policy.redact_secrets:
            return raw_line

        redacted_rules: list[str] = []
        if "result" in msg:
            new_result, matches = redact_value(msg["result"])
            if matches:
                msg["result"] = new_result
                redacted_rules.extend(matches)
        if "error" in msg:
            new_err, matches = redact_value(msg["error"])
            if matches:
                msg["error"] = new_err
                redacted_rules.extend(matches)

        if redacted_rules:
            self.audit.log_event(
                event="redact_response",
                tool=tool_name,
                request_id=req_id,
                redacted_rules=redacted_rules,
            )
            return json.dumps(msg, ensure_ascii=False) + "\n"

        return raw_line


def run_stdio_proxy(
    command: list[str],
    firewall: MCPFirewall,
    *,
    client_in: IO[str] | None = None,
    client_out: IO[str] | None = None,
) -> int:
    """Spawn the upstream MCP server and proxy stdio until exit."""
    cin = client_in or sys.stdin
    cout = client_out or sys.stdout

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    out_lock = threading.Lock()

    def write_client(text: str) -> None:
        with out_lock:
            cout.write(text)
            cout.flush()

    def forward_upstream_to_client() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            processed = firewall.process_upstream_line(line)
            if processed is not None:
                write_client(processed)

    reader = threading.Thread(target=forward_upstream_to_client, daemon=True)
    reader.start()

    try:
        for line in cin:
            to_upstream, immediate_resp = firewall.process_client_line(line)
            if immediate_resp is not None:
                write_client(immediate_resp)
            if to_upstream is not None:
                proc.stdin.write(to_upstream)
                proc.stdin.flush()
    except BrokenPipeError:
        pass
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass

    rc = proc.wait()
    reader.join(timeout=2.0)
    return rc


def _id_key(req_id: Any) -> str:
    return json.dumps(req_id, sort_keys=True)
