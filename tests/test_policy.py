from __future__ import annotations

import pytest

from mcp_firewall.policy import Policy


def test_deny_tools_glob() -> None:
    policy = Policy.from_dict({"default_action": "allow", "deny_tools": ["delete_*", "run_shell"]})
    assert not policy.evaluate_tool_call("delete_file", {"path": "a.txt"}).allowed
    assert not policy.evaluate_tool_call("run_shell", {"cmd": "ls"}).allowed
    assert policy.evaluate_tool_call("read_file", {"path": "a.txt"}).allowed


def test_default_deny_requires_allowlist() -> None:
    policy = Policy.from_dict(
        {
            "default_action": "deny",
            "allow_tools": ["read_*"],
            "deny_tools": ["read_secret"],
        }
    )
    assert policy.evaluate_tool_call("read_file", {}).allowed
    assert not policy.evaluate_tool_call("read_secret", {}).allowed
    assert not policy.evaluate_tool_call("write_file", {}).allowed


def test_arg_rules_block_sensitive_paths() -> None:
    policy = Policy.from_dict(
        {
            "default_action": "allow",
            "arg_rules": [
                {
                    "name": "block_ssh",
                    "tools": ["read_*"],
                    "pattern": r"(/|~)\.ssh(/|$)",
                    "message": "SSH directory access blocked",
                }
            ],
        }
    )
    decision = policy.evaluate_tool_call("read_file", {"path": "/home/user/.ssh/id_rsa"})
    assert not decision.allowed
    assert decision.rule == "arg_rule:block_ssh"
    assert "SSH directory" in decision.reason

    # Unmatched tool is allowed
    assert policy.evaluate_tool_call("list_dir", {"path": "/home/user/.ssh"}).allowed


def test_invalid_policy_raises() -> None:
    with pytest.raises(ValueError, match="default_action"):
        Policy.from_dict({"default_action": "maybe"})

    with pytest.raises(ValueError, match="Invalid regex"):
        Policy.from_dict({"arg_rules": [{"name": "bad", "pattern": "[unclosed"}]})
