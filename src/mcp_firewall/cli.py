"""Command-line interface for mcp-firewall."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from mcp_firewall.audit import AuditLogger
from mcp_firewall.policy import Policy
from mcp_firewall.proxy import MCPFirewall, run_stdio_proxy

DEFAULT_POLICY_JSON = """{
  "default_action": "allow",
  "deny_tools": [
    "execute_command",
    "run_shell",
    "delete_*"
  ],
  "allow_tools": [],
  "redact_secrets": true,
  "redact_arguments": false,
  "arg_rules": [
    {
      "name": "block_ssh_and_aws_creds",
      "tools": ["*"],
      "pattern": "(~|/|\\\\\\\\)\\\\.(ssh|aws|gnupg)(/|\\\\\\\\|$)",
      "message": "Access to credential directories (.ssh, .aws, .gnupg) is blocked"
    },
    {
      "name": "block_env_files",
      "tools": ["read_*", "get_*", "cat_*"],
      "pattern": "(^|/|\\\\\\\\)\\\\.env(\\\\.|$)",
      "message": "Reading .env files is blocked"
    }
  ]
}
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-firewall",
        description="Stdio security proxy and tool-call firewall for MCP servers.",
        epilog="To wrap a server, put its command after --: mcp-firewall [options] -- COMMAND ...",
    )
    sub = parser.add_subparsers(dest="subcommand")

    init_p = sub.add_parser("init", help="Write a starter mcp-firewall.json policy file.")
    init_p.add_argument(
        "-o",
        "--output",
        default="mcp-firewall.json",
        help="Output policy file path (default: mcp-firewall.json)",
    )
    init_p.add_argument("--force", action="store_true", help="Overwrite existing file.")

    check_p = sub.add_parser("check", help="Validate a policy JSON file.")
    check_p.add_argument("--policy", required=True, help="Path to policy JSON file.")

    parser.add_argument("--policy", help="Path to policy JSON file.")
    parser.add_argument("--audit-log", help="Optional path to write JSONL audit events.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Log policy violations without blocking tool calls.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    # Split off the server command first: argparse would read it as a subcommand.
    split = raw.index("--") if "--" in raw else len(raw)
    args = parser.parse_args(raw[:split])

    if args.subcommand == "init":
        out = Path(args.output)
        if out.exists() and not args.force:
            print(f"Error: {out} already exists (use --force to overwrite)", file=sys.stderr)
            return 2
        out.write_text(DEFAULT_POLICY_JSON, encoding="utf-8")
        print(f"Wrote starter policy to {out}")
        return 0

    if args.subcommand == "check":
        try:
            policy = Policy.from_file(args.policy)
        except Exception as exc:
            print(f"Invalid policy: {exc}", file=sys.stderr)
            return 1
        print(
            f"Policy OK: default_action={policy.default_action}, "
            f"deny_tools={len(policy.deny_tools)}, "
            f"allow_tools={len(policy.allow_tools)}, "
            f"arg_rules={len(policy.arg_rules)}"
        )
        return 0

    cmd = raw[split + 1 :]
    if not cmd:
        parser.print_help(sys.stderr)
        return 2

    if shutil.which(cmd[0]) is None and not Path(cmd[0]).exists():
        print(f"Error: upstream command not found: {cmd[0]}", file=sys.stderr)
        return 127

    policy = Policy.from_file(args.policy) if args.policy else Policy()
    audit = AuditLogger(args.audit_log)
    firewall = MCPFirewall(policy=policy, audit=audit, dry_run=args.dry_run)
    return run_stdio_proxy(cmd, firewall)


if __name__ == "__main__":
    raise SystemExit(main())
