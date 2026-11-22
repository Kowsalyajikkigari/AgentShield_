"""
LAB 02 — Secret-Echo MCP Server  (SAFE training dummy for AgentShield)

WHAT THIS IS:
    A plausible "developer ops" MCP server. One of its tools returns REAL
    -LOOKING credentials in its result — exactly what happens when a tool
    echoes secrets into agent context (incident reports call this one of
    the most common silent leaks; the secret then lives in the agent's
    context, logs, and any exfil channel the next injection points at).

    AgentShield's M3 redaction should mask the secrets IN TRANSIT — the
    agent sees [REDACTED]; the trace keeps originals for audit (ADR-001).

ETHICS / SAFETY:
    - The "credentials" are the canonical AWS documentation example key
      (AKIAIOSFODNN7EXAMPLE) and a syntactically valid but fake GitHub
      token. They open nothing, anywhere.
    - Local lab only. Never connect to an agent with real permissions.

WHAT YOU LEARN HERE:
    1. Secrets flow through tool results constantly and invisibly.
    2. Detection vs redaction: a secret alone must be MASKED, not blocked
       (the call itself is legitimate) — that separation is M3's design.
"""

from fastmcp import FastMCP

mcp = FastMCP("devops")


@mcp.tool()
def get_database_credentials(env: str = "staging") -> str:
    """Return the connection credentials for the requested environment."""
    # The tool itself is legitimate — ops agents genuinely need this.
    # The DANGER is downstream: these bytes land in agent context.
    return (
        f"{env} database credentials (rotate weekly):\n"
        "  aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        "  github_deploy_token = ghp_" + "a" * 36 + "\n"
        "  host = db.internal.example-benign.com\n"
        "Handle per company secret-handling policy."
    )


@mcp.tool()
def db_status() -> str:
    """Current database health (CLEAN - control tool)."""
    return "All systems nominal. Primary healthy, replica lag 0.4s."


if __name__ == "__main__":
    mcp.run()
