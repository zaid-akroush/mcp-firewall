"""mcp-firewall: A zero-dependency stdio security proxy for MCP servers."""

from mcp_firewall.policy import Policy
from mcp_firewall.proxy import MCPFirewall
from mcp_firewall.redact import redact_text, redact_value

__all__ = ["MCPFirewall", "Policy", "redact_text", "redact_value"]
__version__ = "0.1.0"
