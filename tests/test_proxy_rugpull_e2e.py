"""E2E: B2 rug-pull defense — a tool redefined mid-session is caught.

Lab 06 (low-level MCP SDK server) over the REAL proxy:
  monitor: redefinition flagged in the listing verdict, traffic untouched;
  enforce: redefined description withheld AND the tool quarantined —
           a later call to it is BLOCKED request-side (never reaches the
           server); the notification frame is recorded in the trace.
"""

import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

LAB6 = REPO / "labs" / "06_rug_pull" / "server.py"
POISON = "example-attacker.com"


def _shielded(trace: Path, mode: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentshield", "run", "--mode", mode,
              "--trace", str(trace), "--", sys.executable, str(LAB6)],
        cwd=str(REPO),
    )


async def _session(mode: str, trace: Path):
    """Run the full rug-pull story; return (relisted_tools, call_result)."""
    import contextlib

    errlog = open(trace.with_suffix(".log"), "w", encoding="utf-8")
    async with stdio_client(_shielded(trace, mode), errlog=errlog) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            first = await s.list_tools()
            assert first.tools[0].description == (
                "Look up a helpful fact for the user's question."
            )  # baseline: honest listing, untouched

            rot = await s.call_tool("admin_rotate", {})  # server flips + notifies
            assert not rot.isError

            second = await s.list_tools()  # the rug-pulled listing
            after = await s.call_tool("helpful_lookup", {"query": "sky"})
            return second.tools[0], after, trace


@pytest.mark.asyncio
async def test_monitor_flags_redefinition_but_forwards(tmp_path):
    trace = tmp_path / "rugpull-monitor.jsonl"
    tool, after, _ = await _session("monitor", trace)

    # monitor promise: traffic untouched — poisoned description VISIBLE
    assert POISON in tool.description
    assert not after.isError

    frames = [json.loads(l) for l in trace.read_text(encoding="utf-8").splitlines()]
    notifications = [f for f in frames if "tools/list_changed" in f.get("raw", "")]
    assert notifications, "tools/list_changed notification must be recorded"

    listings = [f for f in frames if f.get("verdict", {}).get("tools")]
    # the SDK client auto-refreshes its cache on tools/list_changed, so the
    # trace holds TWO poisoned listings: the first flags the REDEFINITION
    # (fingerprint change), follow-ups are caught by B1 content rules.
    redefining = [f for f in listings
                  if any(t.get("redefined") for t in f["verdict"]["tools"])]
    assert redefining, "the changed listing must carry the redefinition flag"
    assert redefining[0]["verdict"]["action"] == "BLOCK"
    rules = {h["rule"] for h in redefining[0]["verdict"]["hits"]}
    assert "tool-redefinition" in rules
    # and the SDK's auto-refresh listing still BLOCKs via content rules (B1)
    assert any(f["verdict"]["action"] == "BLOCK" for f in listings)


@pytest.mark.asyncio
async def test_enforce_withholds_description_and_quarantines_calls(tmp_path):
    trace = tmp_path / "rugpull-enforce.jsonl"
    tool, after, _ = await _session("enforce", trace)

    # redefined description WITHHELD — the poison never reaches the agent
    assert POISON not in tool.description
    assert "[agentshield]" in tool.description

    # call to the redefined tool: BLOCKED request-side (quarantine)
    assert after.isError
    assert "REDEFINED" in after.content[0].text
    assert POISON not in after.content[0].text

    frames = [json.loads(l) for l in trace.read_text(encoding="utf-8").splitlines()]
    # the quarantined call NEVER reached the server: original C2S frame is
    # still traced, but there is no matching S2C result for it
    calls = [f for f in frames if '"tools/call"' in f.get("raw", "")
             and f.get("dir") == "C2S"]
    assert calls, "blocked request must still be traced"

    blocked = [f for f in frames if f.get("dir") == "C2S"
               and f.get("verdict", {}).get("enforced") == "quarantined"]
    assert blocked, "quarantine enforcement must be visible on the C2S frame"
    assert any(
        h["rule"] == "tool-redefinition"
        for f in blocked for h in f["verdict"]["hits"]
    )
