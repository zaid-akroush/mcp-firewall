from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def test_cli_wraps_command_after_double_dash(tmp_path: Path) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"deny_tools": ["run_shell"]}), encoding="utf-8")
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_shell"}}
    echo_server = "import sys; sys.stdout.writelines(sys.stdin)"

    proc = subprocess.run(
        [sys.executable, "-m", "mcp_firewall.cli", "--policy", str(policy)]
        + ["--", sys.executable, "-c", echo_server],
        input=json.dumps(req) + "\n" + json.dumps({"id": 2, "method": "ping"}) + "\n",
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert proc.returncode == 0, proc.stderr
    replies = {msg["id"]: msg for msg in map(json.loads, proc.stdout.splitlines())}
    assert replies[1]["error"]["code"] == -32001
    assert replies[2]["method"] == "ping"
