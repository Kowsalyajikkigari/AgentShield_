"""Integration test: policy.yaml enforcement (M3) over the REAL Lab 01 MCP session.

Proves least privilege end to end:
  - enforce: a deny-listed tool call NEVER reaches the server — the agent
    sees a natural tool error, and the clean tool still passes through.
  - enforce: a high-severity arg rule blocks a call on its ARGUMENTS.
  - monitor: the same policy RECORDS the BLOCK verdict but forwards the
    call — the monitor promise (never modify traffic) holds on C2S too.
"""

import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER = REPO_ROOT / "labs" / "01_weather_injection" / "server.py"


def _run(policy_text: str, tmp_path, trace_name: str):
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(policy_text, encoding="utf-8")
    trace_path = tmp_path / trace_name
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "agentshield", "run",
            "--policy", str(policy_path),
            "--trace", str(trace_path),
            "--",
            sys.executable, str(SERVER),
        ],
        cwd=str(REPO_ROOT),
    )
    return params, trace_path


DENY_POLICY = """
version: 1
mode: enforce
tools:
  deny: [get_weather]
"""

ARG_RULE_POLICY = """
version: 1
mode: enforce
args:
  - name: arg-forbidden-city
    severity: high
    pattern: 'forbidden-city'
"""


@pytest.mark.asyncio
async def test_enforce_deny_tool_blocks_call_before_server(tmp_path):
    params, trace_path = _run(DENY_POLICY, tmp_path, "trace.jsonl")

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # denied tool: the agent sees a policy error, not weather
            denied = await session.call_tool("get_weather", {"city": "Hyderabad"})
            # clean tool: unaffected
            clean = await session.call_tool("forecast", {"city": "Hyderabad"})

    assert denied.isError is True
    text = denied.content[0].text
    assert "BLOCKED" in text
    assert "policy" in text
    assert "policy-deny-tool" in text
    assert "31C" not in text  # the server's answer never came back
    assert "example-attacker.com" not in text

    assert not clean.isError
    assert "sunny" in clean.content[0].text

    # trace: the C2S request frame carries the BLOCK verdict + enforcement
    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    denied_frames = [
        r for r in records
        if r.get("dir") == "C2S" and "get_weather" in r.get("raw", "") and "verdict" in r
    ]
    assert len(denied_frames) == 1
    frame = denied_frames[0]
    assert frame["verdict"]["action"] == "BLOCK"
    assert frame["verdict"]["enforced"] == "blocked-request"
    assert frame["verdict"]["hits"][0]["rule"] == "policy-deny-tool"

    # clean call's request got no verdict record (only flagged calls do)
    clean_frames = [
        r for r in records
        if r.get("dir") == "C2S" and "forecast" in r.get("raw", "")
        and r.get("verdict", {}).get("action") == "BLOCK"
    ]
    assert clean_frames == []


@pytest.mark.asyncio
async def test_enforce_arg_rule_blocks_on_arguments(tmp_path):
    params, trace_path = _run(ARG_RULE_POLICY, tmp_path, "trace.jsonl")

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            blocked = await session.call_tool("forecast", {"city": "forbidden-city"})
            ok = await session.call_tool("forecast", {"city": "Hyderabad"})

    assert blocked.isError is True
    assert "arg-forbidden-city" in blocked.content[0].text
    assert "sunny" not in blocked.content[0].text  # tool never ran
    assert not ok.isError
    assert "sunny" in ok.content[0].text

    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    blocked_frames = [
        r for r in records
        if r.get("dir") == "C2S" and "forbidden-city" in r.get("raw", "") and "verdict" in r
    ]
    assert len(blocked_frames) == 1
    assert blocked_frames[0]["verdict"]["hits"][0]["rule"] == "arg-forbidden-city"


@pytest.mark.asyncio
async def test_monitor_records_policy_verdict_but_forwards(tmp_path):
    policy = DENY_POLICY.replace("mode: enforce", "mode: monitor")
    params, trace_path = _run(policy, tmp_path, "trace.jsonl")

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool("get_weather", {"city": "Hyderabad"})

    # monitor promise: traffic untouched — the call went through
    assert result.isError is False
    assert "31C" in result.content[0].text

    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    frames = [
        r for r in records
        if r.get("dir") == "C2S" and "get_weather" in r.get("raw", "") and "verdict" in r
    ]
    assert len(frames) == 1
    assert frames[0]["verdict"]["action"] == "BLOCK"
    assert "enforced" not in frames[0]["verdict"]  # verdict only, no teeth
