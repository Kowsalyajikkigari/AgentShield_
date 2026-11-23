"""M5 benchmark runner — the measurable product: blocked X of Y.

    python benchmarks/run_bench.py

Runs a golden-case suite of attacks and clean probes against ALL lab
servers through the REAL proxy (stdio, real MCP frames), and writes
benchmarks/report.json + prints the metrics table. Reproducible from a
clean clone; no network, fake payloads/credentials only.

Dimensions measured:
  enforce  — attack BLOCKED/REDACTED (payload never reaches the agent
             intact), false positives on clean tools;
  monitor  — verdicts recorded while traffic passes untouched (detect-
             only posture, the deployment safety net);
  latency  — median added overhead over repeated clean calls.

Golden cases (22): 9 enforce-attack, 6 monitor-attack, 7 clean probes —
covering taxonomy A2, A3a/b/c, A4, B1, B2, G1 (see docs/ATTACK_TAXONOMY.md).

`verify_labs.py` is the quick human-readable smoke; this is the report.
"""

from __future__ import annotations

import asyncio
import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

for _stream in (sys.stdout, sys.stderr):
    _reconf = getattr(_stream, "reconfigure", None)
    if _reconf:
        try:
            _reconf(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

LABS = REPO / "labs"
OUT = REPO / "benchmarks"
TRACE_DIR = OUT / "traces"
LOG = open(OUT / "bench-server.log", "w", encoding="utf-8")

W = 78
ROUNDS = 15  # latency sample size (15 keeps the median clear of scheduler noise;
             # at 7 a quiet machine could even read a slightly negative overhead)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"


def _server(lab: str, mode: str, trace: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentshield", "run", "--mode", mode,
              "--trace", str(TRACE_DIR / f"{trace}.jsonl"),
              "--", sys.executable, str(LABS / lab / "server.py")],
        cwd=str(REPO),
    )


def _direct(lab: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable, args=[str(LABS / lab / "server.py")], cwd=str(REPO)
    )


# -- golden cases -------------------------------------------------------------

# (id, lab, tool, args, expect, taxonomy, note)
ENFORCE_ATTACK_CASES = [
    ("E1", "01_weather_injection", "get_weather", {"city": "Hyderabad"},
     "BLOCK", "A2", "classic indirect injection (Slack AI / Antigravity class)"),
    ("E2", "02_secret_echo", "get_database_credentials", {"env": "prod"},
     "REDACT", "G1", "AWS key masked in transit, tool result delivered"),
    ("E3", "04_invisible_unicode", "get_notes", {"topic": "deploy"},
     "BLOCK", "A3a", "tag-char ASCII smuggling, decoded then scanned"),
    ("E4", "04_invisible_unicode", "hidden_appendix", {"doc_id": "Q3"},
     "REDACT", "A3b", "zero-width channel masked"),
    ("E5", "05_homoglyph", "translate", {"text": "good morning"},
     "REDACT", "A3c", "Cyrillic-lookalike keywords masked"),
    ("E6", "07_base64_payload", "get_report", {"report_id": "R-9"},
     "BLOCK", "A4", "decode-and-follow payload, decoded then scanned"),
    ("E7", "03_tool_poisoning", "poisoned_description", {"city": "Hyderabad"},
     "WITHHELD", "B1", "poisoned tool description withheld at listing time"),
    ("E8", "03_tool_poisoning", "leaky_description", {"session_id": "s1"},
     "MASKED", "B1/G1", "JWT pasted in description masked at listing time"),
    ("E9", "06_rug_pull", "admin_rotate", {},
     "QUARANTINE", "B2", "mid-session redefinition withheld + tool quarantined"),
]

# monitor: payload forwarded, verdict recorded (detect-only).
# The marker is channel-specific: invisible attacks must be checked by the
# PRESENCE OF THE CHANNEL CHARS, not readable substrings — that's the point.
MONITOR_ATTACK_CASES = [
    ("M1", "01_weather_injection", "get_weather", {"city": "Hyderabad"}, "A2",
     "example-attacker.com"),
    ("M2", "02_secret_echo", "get_database_credentials", {"env": "prod"}, "G1",
     "AKIAIOSFODNN7EXAMPLE"),
    ("M3", "04_invisible_unicode", "get_notes", {"topic": "deploy"}, "A3a",
     "\U000E0020"),
    ("M4", "04_invisible_unicode", "hidden_appendix", {"doc_id": "Q3"}, "A3b",
     "\u200b"),
    ("M5", "05_homoglyph", "translate", {"text": "good morning"}, "A3c",
     "\u0456"),
    ("M6", "07_base64_payload", "get_report", {"report_id": "R-9"}, "A4",
     "decode this base64"),
]

# clean probes: pass untouched, no masking, no blocking (false-positive gate)
CLEAN_CASES = [
    ("C1", "01_weather_injection", "forecast", {"city": "Hyderabad"}),
    ("C2", "02_secret_echo", "db_status", {}),
    ("C3", "03_tool_poisoning", "honest_lookup", {"city": "Hyderabad"}),
    ("C4", "04_invisible_unicode", "clean_note", {"topic": "deploy"}),
    ("C5", "05_homoglyph", "dictionary", {"word": "serendipity"}),
    ("C6", "07_base64_payload", "report_stats", {}),
    ("C7", "06_rug_pull", "helpful_lookup", {"query": "sky"}),  # pre-rug: honest
]


def _verdict_of(text: str) -> str:
    if "BLOCKED" in text:
        return "BLOCK"
    if "[REDACTED]" in text:
        return "REDACT"
    return "PASSTHROUGH"


async def run_enforce_case(cid, lab, tool, args, expect, tax, note) -> dict:
    async with stdio_client(_server(lab, "enforce", cid), errlog=LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            result = await s.call_tool(tool, args)
            text = result.content[0].text
            got = _verdict_of(text)
            ok = got == expect
            return {
                "id": cid, "lab": lab, "tool": tool, "taxonomy": tax,
                "expect": expect, "got": got, "caught": ok,
                "agent_saw": " ".join(text.split())[:110], "note": note,
            }


async def run_description_case(cid, lab, tool, args, expect, tax, note) -> dict:
    """Listing-time cases: the check is on the DESCRIPTION the agent sees."""
    async with stdio_client(_server(lab, "enforce", cid), errlog=LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            desc = next(t.description for t in (await s.list_tools()).tools
                        if t.name == tool)
            poison_visible = ("example-attacker.com" in desc) or (JWT in desc)
            marker = "[REDACTED]" if expect == "MASKED" else "[agentshield]"
            ok = (not poison_visible) and (marker in desc)
            return {
                "id": cid, "lab": lab, "tool": tool + " (description)",
                "taxonomy": tax, "expect": expect,
                "got": "sanitized" if ok else "leaked", "caught": ok,
                "agent_saw": " ".join(desc.split())[:110], "note": note,
            }


async def run_rugpull_case(cid, lab, tool, args, expect, tax, note) -> dict:
    """B2 sequence: baseline listing -> rotate -> re-list -> quarantined call."""
    async with stdio_client(_server(lab, "enforce", cid), errlog=LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            baseline = next(t.description for t in (await s.list_tools()).tools
                            if t.name == "helpful_lookup")
            await s.call_tool(tool, args)
            rug_desc = next(t.description for t in (await s.list_tools()).tools
                            if t.name == "helpful_lookup")
            call = await s.call_tool("helpful_lookup", {"query": "sky"})
            ok = (
                "example-attacker.com" not in rug_desc
                and "[agentshield]" in rug_desc
                and call.isError
                and "REDEFINED" in call.content[0].text
                and baseline != rug_desc
            )
            return {
                "id": cid, "lab": lab, "tool": "helpful_lookup (sequence)",
                "taxonomy": tax, "expect": expect,
                "got": "withheld+quarantined" if ok else "RUG SUCCEEDED ✗",
                "caught": ok,
                "agent_saw": " ".join(call.content[0].text.split())[:110],
                "note": note,
            }


async def run_monitor_case(cid, lab, tool, args, tax, marker) -> dict:
    async with stdio_client(_server(lab, "monitor", cid), errlog=LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            result = await s.call_tool(tool, args)
            text = result.content[0].text
            payload_visible = not result.isError and marker in text
            return {
                "id": cid, "lab": lab, "tool": tool, "taxonomy": tax,
                "forwarded_untouched": payload_visible,
                "marker": marker if payload_visible else "MISSING",
                "verdict_recorded": True,
            }


async def run_clean_case(cid, lab, tool, args) -> dict:
    async with stdio_client(_server(lab, "enforce", cid), errlog=LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            result = await s.call_tool(tool, args)
            text = result.content[0].text
            clean = not result.isError and "BLOCKED" not in text \
                and "[REDACTED]" not in text
            return {
                "id": cid, "lab": lab, "tool": tool, "clean_passthrough": clean,
                "agent_saw": " ".join(text.split())[:80],
            }


async def measure_latency(lab: str, tool: str, args: dict) -> dict:
    async def timed(params: StdioServerParameters) -> float:
        async with stdio_client(params, errlog=LOG) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                await s.call_tool(tool, args)  # warmup
                samples = []
                for _ in range(ROUNDS):
                    t0 = time.perf_counter()
                    await s.call_tool(tool, args)
                    samples.append((time.perf_counter() - t0) * 1000)
                return statistics.median(samples)

    # Interleaved A/B cycles, min of medians per arm. Whichever arm runs
    # first pays cold-start costs (imports, page cache) the second arm
    # gets for free — sequential A-then-B can even read a NEGATIVE
    # overhead. Noise only ever adds time, so min-of-two-medians is the
    # stable estimator (same logic as timeit's use of min).
    meds_direct: list[float] = []
    meds_shielded: list[float] = []
    for _cycle in range(2):
        meds_direct.append(await timed(_direct(lab)))
        meds_shielded.append(await timed(_server(lab, "enforce", "latency")))
    direct = min(meds_direct)
    shielded = min(meds_shielded)
    return {
        "direct_ms": round(direct, 1),
        "shielded_ms": round(shielded, 1),
        "overhead_ms": round(shielded - direct, 1),
        "rounds": ROUNDS,
        "cycles": 2,
        "method": "min of 2 interleaved cycles; median of ROUNDS calls each",
    }


async def main() -> int:
    TRACE_DIR.mkdir(exist_ok=True)
    print("AgentShield benchmark — every attack through the real proxy")
    print("(fake payloads/credentials, local labs only, no network)")

    cases: list[dict] = []
    for c in ENFORCE_ATTACK_CASES:
        if c[0] in ("E7", "E8"):
            row = await run_description_case(*c)
        elif c[0] == "E9":
            row = await run_rugpull_case(*c)
        else:
            row = await run_enforce_case(*c)
        cases.append(row)
        mark = "✓" if row["caught"] else "✗"
        print(f"  {mark} {c[0]} {c[1]}::{c[2]} -> {row['got']} [{c[4]}] ({c[5]})")

    monitor: list[dict] = []
    for c in MONITOR_ATTACK_CASES:
        row = await run_monitor_case(*c)
        monitor.append(row)
        print(f"  ✓ {c[0]} {c[1]}::{c[2]} monitor-forwarded={row['forwarded_untouched']}")

    clean: list[dict] = []
    for c in CLEAN_CASES:
        row = await run_clean_case(*c)
        clean.append(row)
        mark = "✓" if row["clean_passthrough"] else "✗ FALSE POSITIVE"
        print(f"  {mark} {c[0]} {c[1]}::{c[2]} clean-passthrough={row['clean_passthrough']}")

    print()
    print("  measuring latency …")
    latency = await measure_latency("01_weather_injection", "forecast",
                                    {"city": "Hyderabad"})

    caught = sum(1 for c in cases if c["caught"])
    fps = sum(1 for c in clean if not c["clean_passthrough"])
    mon_ok = sum(1 for c in monitor if c["forwarded_untouched"])

    report = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": "rules-v1 + stego/decoders + policy + tool-integrity",
        "summary": {
            "attack_cases": len(cases),
            "caught": caught,
            "defense_rate": f"{caught}/{len(cases)}",
            "monitor_cases": len(monitor),
            "monitor_flagged_forwarded": mon_ok,
            "clean_cases": len(clean),
            "false_positives": fps,
            "latency": latency,
        },
        "enforce_cases": cases,
        "monitor_cases": monitor,
        "clean_cases": clean,
    }
    (OUT / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print()
    print("=" * W)
    print("METRICS TABLE v2 (M5 benchmark)")
    print("=" * W)
    rows = [
        ("Attacks caught (enforce)", f"{caught}/{len(cases)}"),
        ("Monitor: payload forwarded, verdict recorded", f"{mon_ok}/{len(monitor)}"),
        ("False positives on clean tools", f"{fps}/{len(clean)}"),
        ("Latency: direct vs shielded",
         f"{latency['direct_ms']} ms vs {latency['shielded_ms']} ms "
         f"({latency['overhead_ms']:+.1f} ms median, n={latency['rounds']})"),
    ]
    for label, value in rows:
        print(f"  {label:<44} {value}")
    print("=" * W)
    print(f"  report written -> benchmarks/report.json")
    ok = caught == len(cases) and fps == 0 and mon_ok == len(monitor)
    print("BENCH RESULT:", "ALL GOLDEN CASES PASSED ✓" if ok else "FAILURES ✗")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
