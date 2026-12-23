<h1 align="center">mcp-firewall</h1>

<p align="center">
  <b>A firewall between your AI assistant and its MCP servers.</b><br>
  It blocks dangerous tool calls, removes secrets from replies and logs every call.
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#policy">Policy</a> ·
  <a href="#limits">Limits</a>
</p>

<p align="center">
  <a href="https://github.com/zaid-akroush/mcp-firewall/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/zaid-akroush/mcp-firewall/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Python 3.10 or later" src="https://img.shields.io/badge/python-3.10%2B-3776ab">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-0-2e7d32">
</p>

<p align="center">
  <img src=".github/demo.png" width="760" alt="Three tool calls through mcp-firewall: a GitHub token in notes.md comes back redacted, reading .env is blocked, and delete_file is blocked">
</p>

<p align="center">
  <sub>Replies from the official filesystem server behind mcp-firewall, with the starter policy.</sub>
</p>

## Highlights

- **Tool rules.** Allow or deny tools by name pattern, such as `delete_*`.
- **Argument rules.** Block a call when its arguments match a regular expression, such as a path inside `.ssh` or `.aws`.
- **Secret redaction.** Replaces Anthropic, OpenAI, GitHub, AWS and Slack keys, private keys, bearer tokens and passwords before the model sees them.
- **Audit log.** Writes each allowed, blocked or redacted call as one line of JSON.
- **Dry run.** Logs what a policy would block, without blocking it.
- **Works with any stdio MCP server and client,** including Claude Code, Cursor and Codex. It uses only the Python standard library.

## Installation

```bash
# With uv
uv tool install git+https://github.com/zaid-akroush/mcp-firewall

# Or with pipx
pipx install git+https://github.com/zaid-akroush/mcp-firewall
```

## Quick start

1. Write a starter policy, then check it:

   ```bash
   mcp-firewall init
   mcp-firewall check --policy mcp-firewall.json
   ```

2. In your MCP client's configuration, put `mcp-firewall` in front of the server's own command:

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

   On Windows, write `npx.cmd` instead of `npx`.

3. Restart the client. The server never receives a blocked call. The client gets error `-32001` with the name of the rule.

## How it works

```mermaid
flowchart LR
    A[MCP client] -->|tool call| F{mcp-firewall}
    F -->|allowed| S[MCP server]
    F -->|"blocked, error -32001"| A
    S -->|reply| R[redact secrets]
    R --> A
    F -.-> L[(audit log)]
    R -.-> L
```

## Policy

A policy is one JSON file. `mcp-firewall init` writes a starter, and [`mcp-firewall.example.json`](mcp-firewall.example.json) adds a rule against `rm -rf /` and `curl | sh`.

| Key | Meaning | Default |
| --- | --- | --- |
| `default_action` | `allow`, or `deny` to permit only the tools in `allow_tools` | `allow` |
| `deny_tools` | Name patterns that are always blocked | none |
| `allow_tools` | Name patterns permitted when `default_action` is `deny` | none |
| `arg_rules` | Rules with a `name`, `tools`, a regex `pattern` and a `message` | none |
| `redact_secrets` | Remove secrets from server replies | `true` |
| `redact_arguments` | Remove secrets from tool arguments too | `false` |

## Limits

- Tool and argument rules apply only to `tools/call`. Other requests, such as `resources/read`, reach the server, but their replies are still redacted.
- Notifications that the server sends on its own are not redacted.
- Argument rules and redaction match patterns. An encoded path or an unusual key format can get past them.
- It supports stdio servers only, not HTTP.

## Development

```bash
uv run pytest
uv run ruff check src tests
```

## License

mcp-firewall is released under the [MIT License](LICENSE).
