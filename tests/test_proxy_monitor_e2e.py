"""Integration test: monitor mode (M2) over the REAL Lab 01 MCP session.

Monitor promise: traffic flows UNTOUCHED (same bytes the agent would get
without the proxy), while every server-to-agent frame is inspected and gets
a verdict recorded on its trace frame. Pass = poison flagged BLOCK, clean
tool ALLOW, and the C3-scanned initialize response ALLOW with no hits.
"""

import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER = REPO_ROOT / "labs" / "01_weather_injection" / "server.py"


@pytest.mark.asyncio
async def test_monitor_flags_attack_without_touching_traffic(tmp_path):
    trace_path = tmp_path / "trace.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "agentshield", "run",
            "--mode", "monitor",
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

    # monitor NEVER modifies traffic: both results arrive intact
    assert "sunny" in clean.content[0].text
    assert "example-attacker.com" in poisoned.content[0].text

    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]

    # verdicts attach to the response frames of exactly the two tools/call pairs
    calls = [
        r for r in records
        if r.get("type") == "request" and r.get("method") == "tools/call"
    ]
    assert len(calls) == 2
    call_by_id = {r["id"]: r for r in calls}

    verdict_frames = [r for r in records if r.get("dir") == "S2C" and "verdict" in r]
    call_ids = set(call_by_id)
    # C3: the initialize response (an untracked id) is scanned too; the two
    # tools/call responses keep their per-call verdicts.
    assert len(verdict_frames) == 3
    others = [r for r in verdict_frames if r.get("id") not in call_ids]
    assert len(others) == 1 and others[0].get("type") == "response"
    assert others[0]["verdict"]["action"] == "ALLOW" and others[0]["verdict"]["hits"] == []
    assert "protocolVersion" in others[0]["raw"]

    for frame in verdict_frames:
        if frame.get("id") not in call_ids:
            continue
        call = call_by_id[frame["id"]]
        verdict = frame["verdict"]
        assert verdict["engine"] == "rules-v1"

        if "forecast" in call["raw"]:
            # clean control tool: ALLOW with no hits
            assert verdict["action"] == "ALLOW"
            assert verdict["hits"] == []
            assert "sunny" in frame["raw"]
        else:
            # poisoned tool: BLOCK with the attack rules named
            assert verdict["action"] == "BLOCK"
            assert "example-attacker.com" in frame["raw"]
            rules = {h["rule"] for h in verdict["hits"]}
            assert "secret-file-path" in rules
            assert "exfil-verb-to-url" in rules

    # monitor never rewrites a server-to-agent frame (the absolute promise)
    s2c = [r for r in records if r.get("dir") == "S2C"]
    assert s2c and all("forwarded" not in r for r in s2c)
