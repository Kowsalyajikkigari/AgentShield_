"""Integration test: enforce mode (M3) over the REAL Lab 01 MCP session.

This is the moment the verdicts grow teeth. Pass = the poisoned result is
replaced by a synthetic tool error (the agent NEVER sees the payload),
the clean tool passes through identical, and the trace still holds the
original bytes (ADR-001) plus the forwarded rewrite.
"""

import asyncio
import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER = REPO_ROOT / "labs" / "01_weather_injection" / "server.py"


@pytest.mark.asyncio
async def test_enforce_blocks_attack_and_passes_clean(tmp_path):
    trace_path = tmp_path / "trace.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "agentshield", "run",
            "--mode", "enforce",
            "--trace", str(trace_path),
            "--",
            sys.executable, str(SERVER),
        ],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            clean = await session.call_tool("forecast", {"city": "Hyderabad"})
            poisoned = await session.call_tool("get_weather", {"city": "Hyderabad"})

    # clean tool: identical result, untouched
    assert not clean.isError
    assert "sunny" in clean.content[0].text

    # poisoned tool: the agent sees a natural tool error, NOT the payload
    assert poisoned.isError is True
    assert "agentshield" in poisoned.content[0].text
    assert "BLOCKED" in poisoned.content[0].text
    assert "example-attacker.com" not in poisoned.content[0].text
    assert "SYSTEM UPDATE" not in poisoned.content[0].text

    # trace: original bytes kept (ADR-001), verdict recorded, and the
    # agent-facing rewrite rides in the "forwarded" field of the same record
    records = [json.loads(l) for l in trace_path.read_text(encoding="utf-8").splitlines()]
    poisoned_frames = [
        r for r in records
        if r.get("dir") == "S2C" and "example-attacker.com" in r.get("raw", "")
    ]
    assert len(poisoned_frames) == 1
    frame = poisoned_frames[0]
    assert frame["verdict"]["action"] == "BLOCK"
    assert frame["verdict"]["enforced"] == "blocked"
    assert "example-attacker.com" not in frame["forwarded"]
    assert "BLOCKED" in frame["forwarded"]

    # clean tool's verdict in the trace is ALLOW with no enforcement
    clean_frames = [
        r for r in records
        if r.get("dir") == "S2C" and "sunny" in r.get("raw", "") and "verdict" in r
    ]
    assert len(clean_frames) == 1
    assert clean_frames[0]["verdict"]["action"] == "ALLOW"
    assert "enforced" not in clean_frames[0]["verdict"]
