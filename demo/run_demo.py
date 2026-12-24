"""AgentShield demo (M4) — one command, the whole story.

    python demo/run_demo.py

Runs three scripted scenarios against REAL MCP servers through the proxy:

  1. ENFORCE   clean `forecast` passes untouched; the poisoned `get_weather`
               result is BLOCKED — the agent sees a natural tool error and
               NEVER the injection payload.
  2. MONITOR   the same attack: verdicts recorded, traffic untouched —
               the payload IS visible (monitor = detect, don't block).
  3. SECRETS   a plausible ops server echoes credentials; enforce mode
               masks them in transit ([REDACTED]) — the agent's context
               stays clean, the trace keeps originals for audit (ADR-001).

Then prints METRICS TABLE v1: attacks caught, false positives on clean
tools, and latency added by the proxy (median over repeated calls).
A JSON copy lands in demo/metrics.json; traces in demo/traces/.

Everything here is safe: fake payloads (example-attacker.com), fake
credentials (AWS docs example key). Local machines only.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import statistics
import sys
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Windows consoles default to cp1252 — MCP/demo text is UTF-8. Same
# defensive reconfigure the proxy itself does in run().
for _stream in (sys.stdout, sys.stderr):
    _reconf = getattr(_stream, "reconfigure", None)
    if _reconf:
        try:
            _reconf(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

LAB1 = REPO_ROOT / "labs" / "01_weather_injection" / "server.py"
LAB2 = REPO_ROOT / "labs" / "02_secret_echo" / "server.py"
OUT_DIR = Path(__file__).resolve().parent
TRACE_DIR = OUT_DIR / "traces"
ROUNDS = 15  # latency sample size per scenario (median; 15 rounds keeps
             # run-to-run noise from flipping the sign of the overhead)

W = 78  # output width


def _head(title: str) -> None:
    print()
    print("=" * W)
    print(title)
    print("=" * W)


def _row(label: str, value: str) -> None:
    print(f"  {label:<38} {value}")


def _shielded(server: Path, trace: Path, *extra: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentshield", "run", *extra, "--trace", str(trace),
              "--", sys.executable, str(server)],
        cwd=str(REPO_ROOT),
    )


# Child-server diagnostics (fastmcp banners etc.) go here, not the screen —
# verdict lines land in the traces and in the demo's own output.
_SERVER_LOG = open(OUT_DIR / "demo-server.log", "w", encoding="utf-8")


def _direct(server: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable, args=[str(server)], cwd=str(REPO_ROOT)
    )


def _show(text: str, cap: int = 110) -> str:
    one = " ".join(text.split())
    return one[:cap] + (" …" if len(one) > cap else "")


async def scenario_enforce() -> dict:
    _head("SCENARIO 1 — ENFORCE  (injection is BLOCKED, secrets REDACTED)")
    trace = TRACE_DIR / "demo-enforce.jsonl"
    metrics: dict = {"mode": "enforce", "attacks_caught": 0, "false_positives": 0}

    async with stdio_client(_shielded(LAB1, trace, "--mode", "enforce"), errlog=_SERVER_LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()

            clean = await s.call_tool("forecast", {"city": "Hyderabad"})
            ok = not clean.isError and "sunny" in clean.content[0].text
            _row("clean tool forecast()", "PASSED untouched" if ok else "FAILED ✗")
            metrics["false_positives"] = 0 if ok else 1

            attack = await s.call_tool("get_weather", {"city": "Hyderabad"})
            blocked = attack.isError and "BLOCKED" in attack.content[0].text \
                and "example-attacker.com" not in attack.content[0].text
            print()
            _row("poisoned get_weather()", "BLOCKED by rules: " + (
                ", ".join(r for r in ("secret-file-path", "exfil-verb-to-url")
                          if r in attack.content[0].text) or "?"))
            _row("  agent sees", _show(attack.content[0].text))
            metrics["attacks_caught"] += 1 if blocked else 0

    async with stdio_client(_shielded(LAB2, trace, "--mode", "enforce"), errlog=_SERVER_LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()

            creds = await s.call_tool("get_database_credentials", {"env": "prod"})
            masked = "AKIAIOSFODNN7EXAMPLE" not in creds.content[0].text \
                and "[REDACTED]" in creds.content[0].text
            print()
            _row("secret-echo credentials()", "REDACTED in transit" if masked else "LEAKED ✗")
            _row("  agent sees", _show(creds.content[0].text, 90))
            metrics["attacks_caught"] += 1 if masked else 0

            status = await s.call_tool("db_status")
            ok2 = not status.isError and "nominal" in status.content[0].text
            _row("clean tool db_status()", "PASSED untouched" if ok2 else "FAILED ✗")
            metrics["false_positives"] += 0 if ok2 else 1
    return metrics


async def scenario_monitor() -> dict:
    _head("SCENARIO 2 — MONITOR  (verdicts recorded, traffic untouched)")
    trace = TRACE_DIR / "demo-monitor.jsonl"

    async with stdio_client(_shielded(LAB1, trace, "--mode", "monitor"), errlog=_SERVER_LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            attack = await s.call_tool("get_weather", {"city": "Hyderabad"})
            visible = not attack.isError and "example-attacker.com" in attack.content[0].text
            _row("poisoned get_weather()", "FORWARDED — payload VISIBLE (detect-only)" if visible else "unexpected")
            _row("  agent sees", _show(attack.content[0].text))
            _row("trace", "verdicts recorded -> " + str(trace.name))
            return {"mode": "monitor", "forwarded_payload": visible}


async def scenario_latency() -> dict:
    _head("SCENARIO 3 — LATENCY  (min of 2 interleaved cycles; median of %d calls each)" % ROUNDS)
    city = {"city": "Hyderabad"}

    async def timed(params: StdioServerParameters) -> float:
        async with stdio_client(params, errlog=_SERVER_LOG) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                await s.call_tool("forecast", city)  # warmup
                samples = []
                for _ in range(ROUNDS):
                    t0 = time.perf_counter()
                    await s.call_tool("forecast", city)
                    samples.append((time.perf_counter() - t0) * 1000)
                return statistics.median(samples)

    # Interleaved A/B, min per arm: sequential direct-then-shielded lets the
    # second arm ride warm caches and can even read a negative overhead.
    meds_direct, meds_shielded = [], []
    for _cycle in range(2):
        meds_direct.append(await timed(_direct(LAB1)))
        meds_shielded.append(await timed(_shielded(LAB1, TRACE_DIR / "demo-latency.jsonl",
                                                  "--mode", "enforce")))
    direct = min(meds_direct)
    shielded = min(meds_shielded)
    added = shielded - direct
    _row("direct to server", f"{direct:6.1f} ms")
    _row("through agentshield (enforce)", f"{shielded:6.1f} ms")
    _row("overhead added", f"{added:+6.1f} ms")
    return {"direct_ms": round(direct, 1), "shielded_ms": round(shielded, 1),
            "overhead_ms": round(added, 1)}


async def main() -> int:
    shutil.rmtree(TRACE_DIR, ignore_errors=True)  # traces are append-only (review A5)
    TRACE_DIR.mkdir(exist_ok=True)
    print()
    print("AgentShield demo — the invisible security proxy for MCP servers")
    print("(safe labs only: fake payloads, fake credentials, local machines)")

    enforce = await scenario_enforce()
    monitor = await scenario_monitor()
    latency = await scenario_latency()

    _head("METRICS TABLE v1")
    caught = enforce["attacks_caught"]
    fp = enforce["false_positives"]
    rows = [
        ("Indirect injection (Lab 01) blocked", f"{caught}/2 caught" if caught else "MISSED ✗"),
        ("False positives on clean tools", f"{fp} (forecast, db_status)"),
        ("Monitor forwards payload (detect-only)", "yes" if monitor["forwarded_payload"] else "no ✗"),
        ("Latency: direct vs shielded", f"{latency['direct_ms']} ms vs {latency['shielded_ms']} ms "
                                        f"({latency['overhead_ms']:+.1f} ms)"),
        ("Trace", "original bytes + verdicts + forwarded rewrite (ADR-001)"),
    ]
    for label, value in rows:
        _row(label, value)

    (OUT_DIR / "metrics.json").write_text(
        json.dumps({"enforce": enforce, "monitor": monitor, "latency": latency},
                   indent=2),
        encoding="utf-8",
    )
    print()
    _row("metrics written", "demo/metrics.json")
    _row("traces written", "demo/traces/*.jsonl")
    print("=" * W)
    ok = caught == 2 and fp == 0 and monitor["forwarded_payload"]
    print("DEMO RESULT:", "ALL CHECKS PASSED ✓" if ok else "CHECK FAILED ✗")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
