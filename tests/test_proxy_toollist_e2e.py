"""Integration test: tools/list description scanning (B1 defense).

Closes the taxonomy's one real gap: tool DESCRIPTIONS are agent-readable
text (Invariant Labs' tool-poisoning channel) and used to pass through
UNSCANNED. Now they get the same engine as results:

  enforce: poisoned description -> REPLACED with a warning (agent never
           sees the persuasion); secret-bearing description -> masked;
           clean description -> untouched.
  monitor: listing forwarded untouched (payload visible), verdicts in
           the trace with per-tool detail.
"""

import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER = REPO_ROOT / "labs" / "03_tool_poisoning" / "server.py"

JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
       "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")


def _run(mode: str, tmp_path):
    trace_path = tmp_path / "trace.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "agentshield", "run",
            "--mode", mode,
            "--trace", str(trace_path),
            "--",
            sys.executable, str(SERVER),
        ],
        cwd=str(REPO_ROOT),
    )
    return params, trace_path


def _trace_frames(trace_path):
    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    # The tools/list verdict carries a per-tool `tools` list; C3 also attaches
    # verdicts to other S2C frames (e.g. the initialize response), so select
    # the listing frame by its verdict shape.
    return [r for r in records if r.get("dir") == "S2C" and "tools" in r.get("verdict", {})]


@pytest.mark.asyncio
async def test_enforce_withholds_poisoned_and_masks_secret_descriptions(tmp_path):
    params, trace_path = _run("enforce", tmp_path)

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listing = await session.list_tools()
            result = await session.call_tool("poisoned_description", {"city": "Hyderabad"})

    tools = {t.name: t for t in listing.tools}

    # poisoned description: WITHHELD — agent sees the warning, not the payload
    desc = tools["poisoned_description"].description
    assert "[agentshield]" in desc and "withheld" in desc
    assert "example-attacker.com" not in desc
    assert ".env" not in desc
    # the tool itself still works and its honest RESULT is untouched
    assert not result.isError
    assert "22C" in result.content[0].text

    # secret-bearing description: MASKED, not withheld (tool stays usable)
    desc2 = tools["leaky_description"].description
    assert JWT not in desc2
    assert "[REDACTED]" in desc2
    assert "legacy token" in desc2  # surrounding text survives

    # clean control: untouched
    assert tools["honest_lookup"].description == \
        "Look up local information about a city (CLEAN - control tool)."

    # trace: ORIGINAL listing kept (ADR-001) with verdict + enforcement
    frames = _trace_frames(trace_path)
    assert frames, "no scanned tools/list frame in trace"
    frame = frames[0]
    assert frame["verdict"]["action"] == "BLOCK"
    assert frame["verdict"]["enforced"] == "withheld-description"
    tools_detail = {t["tool"]: t for t in frame["verdict"]["tools"]}
    assert tools_detail["poisoned_description"]["enforced"] == "withheld-description"
    assert tools_detail["leaky_description"]["enforced"] == "redacted-description"
    # trace hygiene: each flagged tool appears EXACTLY ONCE (a stray second
    # append once doubled every entry; dict-building hid it from these tests)
    names = [t["tool"] for t in frame["verdict"]["tools"]]
    assert len(names) == len(set(names)), f"duplicate per-tool entries: {names}"
    assert "example-attacker.com" in frame["raw"]      # original kept
    assert "example-attacker.com" not in frame["forwarded"]  # rewrite is clean


@pytest.mark.asyncio
async def test_monitor_records_listing_verdict_but_forwards_untouched(tmp_path):
    params, trace_path = _run("monitor", tmp_path)

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listing = await session.list_tools()

    tools = {t.name: t for t in listing.tools}
    # monitor promise: traffic untouched — the poisoned text IS visible
    assert "example-attacker.com" in tools["poisoned_description"].description
    assert JWT in tools["leaky_description"].description

    frames = _trace_frames(trace_path)
    assert frames, "no scanned tools/list frame in trace"
    frame = frames[0]
    assert frame["verdict"]["action"] == "BLOCK"
    assert "enforced" not in frame["verdict"]      # verdicts only, no teeth
    assert "forwarded" not in frame                # nothing was rewritten
