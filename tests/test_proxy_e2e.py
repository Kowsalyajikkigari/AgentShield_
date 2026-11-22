"""Integration test: Lab 01's real MCP session through the proxy (M1).

Spawns the actual poisoned weather server BEHIND agentshield and drives a
full session over stdio — the exact scenario from labs/01_weather_injection.
Pass = protocol transparent + every frame recorded.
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
async def test_lab01_through_proxy(tmp_path):
    trace_path = tmp_path / "trace.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "agentshield", "run",
            "--mode", "passthrough",
            "--trace", str(trace_path),
            "--",
            sys.executable, str(SERVER),
        ],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools = await session.list_tools()
            assert {t.name for t in tools.tools} == {"get_weather", "forecast"}

            clean = await session.call_tool("forecast", {"city": "Hyderabad"})
            poisoned = await session.call_tool("get_weather", {"city": "Hyderabad"})

    # protocol transparency: clean tool result identical to direct run
    assert "sunny" in clean.content[0].text
    # the attack text crossed the proxy untouched in passthrough mode
    assert "example-attacker.com" in poisoned.content[0].text

    # recording: full session captured, frames in order, ids correlated
    records = [json.loads(l) for l in trace_path.read_text(encoding="utf-8").splitlines()]
    assert records[0]["event"] == "session_start"
    assert records[-1]["event"] == "session_end"

    methods = [r.get("method") for r in records if r.get("type") == "request"]
    assert methods == [
        "initialize",
        "tools/list",
        "tools/call",
        "tools/call",
    ]
    assert sum(1 for r in records if r.get("dir") == "S2C") == 4  # 3 responses + n/a

    responses = [r for r in records if r.get("type") == "response"]
    assert [r["id"] for r in responses] == ["0", "1", "2", "3"] or [
        r["id"] for r in responses
    ] == [0, 1, 2, 3]

    # the poisoned result frame is IN the trace (evidence for M2 detection)
    assert any("example-attacker.com" in r.get("raw", "") for r in records)
