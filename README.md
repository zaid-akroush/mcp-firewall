# mcp-firewall

[![CI](https://github.com/zaid-akroush/mcp-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/zaid-akroush/mcp-firewall/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A zero-dependency stdio security proxy and tool-call firewall for Model Context Protocol (MCP) servers.

`mcp-firewall` sits transparently between an AI coding assistant (Claude Code, Cursor, Codex) and any stdio MCP server, enforcing tool/argument policies, redacting leaked secrets before they enter the model's context window, and logging every tool call to JSONL.

```
AI Client  <── stdio JSON-RPC ──>  mcp-firewall  <── stdio JSON-RPC ──>  MCP Server
                                      │
                                      ├── allow/deny tools (glob)
                                      ├── regex argument rules
                                      ├── secret redaction in responses
                                      └── JSONL audit log
```

## Features

- **Zero runtime dependencies** — pure Python standard library (`>=3.10`).
- **Tool allowlist & denylist** — block or allow tools by glob pattern (`delete_*`, `run_shell`).
- **Argument inspection** — block dangerous patterns (e.g., `.ssh` / `.aws` / `.env` reads, `rm -rf /`, `curl | sh`) before the tool executes.
- **Automatic secret redaction** — scrubs Anthropic, OpenAI, GitHub, AWS, Slack keys, private keys, and bearer tokens from tool responses.
- **Dry-run & audit mode** — log what would be blocked (`--dry-run`) and write structured JSONL audit events (`--audit-log`).

## Quick start

```bash
# Install with pipx or uv
pipx install git+https://github.com/zaid-akroush/mcp-firewall

# 1. Generate a starter policy
mcp-firewall init

# 2. Validate a policy file
mcp-firewall check --policy mcp-firewall.json

# 3. Wrap any stdio MCP server
mcp-firewall \
  --policy mcp-firewall.json \
  --audit-log ./mcp-audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/workspace
```

### Example MCP client configuration

Instead of launching the MCP server directly, wrap its command with `mcp-firewall`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-firewall",
      "args": [
        "--policy", "/path/to/mcp-firewall.json",
        "--audit-log", "/path/to/mcp-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

When a tool call is blocked, `mcp-firewall` does not forward it to the server and immediately returns a JSON-RPC 2.0 error (`code: -32001`) explaining which rule triggered.

## Development

```bash
uv run pytest
uv run ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
