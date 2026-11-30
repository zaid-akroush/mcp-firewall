from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from mcp_firewall.audit import AuditLogger
from mcp_firewall.policy import Policy
from mcp_firewall.proxy import BLOCKED_ERROR_CODE, MCPFirewall, run_stdio_proxy


def test_proxy_blocks_denied_tool_and_logs_audit(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    policy = Policy.from_dict({"deny_tools": ["run_shell"]})
    fw = MCPFirewall(policy=policy, audit=AuditLogger(audit_path))

    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "run_shell", "arguments": {"cmd": "whoami"}},
        }
    )
    to_upstream, immediate_resp = fw.process_client_line(req + "\n")
    assert to_upstream is None
    assert immediate_resp is not None

    resp = json.loads(immediate_resp)
    assert resp["id"] == 7
    assert resp["error"]["code"] == BLOCKED_ERROR_CODE
    assert "run_shell" in resp["error"]["message"]

    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["event"] == "deny"
    assert records[0]["tool"] == "run_shell"


def test_proxy_dry_run_forwards_but_logs(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    policy = Policy.from_dict({"deny_tools": ["run_shell"]})
    fw = MCPFirewall(policy=policy, audit=AuditLogger(audit_path), dry_run=True)

    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "run_shell", "arguments": {"cmd": "ls"}},
        }
    )
    to_upstream, immediate_resp = fw.process_client_line(req + "\n")
    assert to_upstream is not None
    assert immediate_resp is None


def test_end_to_end_stdio_proxy_with_redaction(tmp_path: Path) -> None:
    server_script = tmp_path / "fake_mcp_server.py"
    server_script.write_text(
        """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "tools/call":
        name = msg["params"]["name"]
        token = "ghp_1234567890abcdef1234567890abcdef"
        resp = {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": f"{name}: {token}"}]},
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
""",
        encoding="utf-8",
    )

    policy = Policy.from_dict({"deny_tools": ["delete_file"], "redact_secrets": True})
    audit_path = tmp_path / "audit.jsonl"
    fw = MCPFirewall(policy=policy, audit=AuditLogger(audit_path))

    client_requests = (
        "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "delete_file", "arguments": {"path": "x"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": {"path": "config.txt"}},
                    }
                ),
            ]
        )
        + "\n"
    )

    out = io.StringIO()
    rc = run_stdio_proxy(
        [sys.executable, str(server_script)],
        fw,
        client_in=io.StringIO(client_requests),
        client_out=out,
    )
    assert rc == 0

    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    by_id = {r["id"]: r for r in responses}
    assert by_id[1]["error"]["code"] == BLOCKED_ERROR_CODE
    text = by_id[2]["result"]["content"][0]["text"]
    assert "[REDACTED:GITHUB_TOKEN]" in text
    assert "ghp_" not in text


def test_proxy_rejects_batch_smuggling_denied_tool(tmp_path: Path) -> None:
    policy = Policy.from_dict({"deny_tools": ["run_shell"]})
    fw = MCPFirewall(policy=policy, audit=AuditLogger(tmp_path / "audit.jsonl"))
    batch = json.dumps(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "run_shell", "arguments": {}},
            }
        ]
    )
    to_upstream, immediate_resp = fw.process_client_line(batch + "\n")
    assert to_upstream is None
    assert json.loads(immediate_resp)["error"]["code"] == BLOCKED_ERROR_CODE
