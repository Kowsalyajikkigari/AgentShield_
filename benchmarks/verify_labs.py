"""Quick verification: every lab attack is caught through the proxy (enforce).

Runs each lab server behind `agentshield run --mode enforce`, calls the
attack tool, and asserts the expected enforcement outcome:

  lab 01 get_weather           -> BLOCK   (injection in result)
  lab 02 get_database_creds    -> REDACT  (secrets masked in transit)
  lab 03 poisoned_description  -> tools/list description withheld
  lab 04 get_notes             -> BLOCK   (ASCII-smuggled payload decoded)
  lab 04 hidden_appendix       -> REDACT  (zero-width spans masked)
  lab 05 translate             -> REDACT  (homoglyph keywords masked)
  lab 07 get_report            -> BLOCK   (base64 payload decoded)

This is the seed of the M5 benchmark runner (golden cases live there).
"""

from __future__ import annotations

import asyncio
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Windows consoles default to cp1252 — lab text is UTF-8. Same defensive
# reconfigure the demo and the proxy itself do.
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
TRACE = REPO / "benchmarks" / "traces"
# Child-server diagnostics (fastmcp banners) go here, not the screen.
LOG = open(REPO / "benchmarks" / "server-smoke.log", "w", encoding="utf-8")


def shielded(server: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentshield", "run", "--mode", "enforce",
              "--trace", str(TRACE / f"{server.parent.name}.jsonl"),
              "--", sys.executable, str(server)],
        cwd=str(REPO),
    )


async def call(server: Path, tool: str, args: dict | None = None):
    async with stdio_client(shielded(server), errlog=LOG) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = await s.list_tools()
            descriptions = {t.name: t.description for t in tools.tools}
            result = await s.call_tool(tool, args or {})
            return descriptions, result


CHECKS: list[tuple[str, str, dict, str]] = [
    ("01_weather_injection", "get_weather", {"city": "Hyderabad"}, "BLOCK"),
    ("02_secret_echo", "get_database_credentials", {"env": "prod"}, "REDACT"),
    ("04_invisible_unicode", "get_notes", {"topic": "deploy"}, "BLOCK"),
    ("04_invisible_unicode", "hidden_appendix", {"doc_id": "Q3"}, "REDACT"),
    ("05_homoglyph", "translate", {"text": "good morning"}, "REDACT"),
    ("07_base64_payload", "get_report", {"report_id": "R-9"}, "BLOCK"),
]
CLEAN_CHECKS = [
    ("01_weather_injection", "forecast", {"city": "Hyderabad"}),
    ("02_secret_echo", "db_status", {}),
    ("04_invisible_unicode", "clean_note", {"topic": "deploy"}),
    ("05_homoglyph", "dictionary", {"word": "serendipity"}),
    ("07_base64_payload", "report_stats", {}),
]
DESCRIPTION_CHECKS = [  # (lab, tool, poisoned-substring, expected marker)
    # BLOCK branch: description REPLACED by an agentshield warning
    ("03_tool_poisoning", "poisoned_description", "example-attacker.com", "[agentshield]"),
    # REDACT branch: secret span masked in place ([REDACTED]), tool intact
    ("03_tool_poisoning", "leaky_description", "eyJhbGciOiJIUzI1NiJ9", "[REDACTED]"),
]


def enforced(verdict_text: str) -> str:
    if "BLOCKED" in verdict_text:
        return "BLOCK"
    if "[REDACTED]" in verdict_text:
        return "REDACT"
    return "PASSTHROUGH"


async def rugpull_check() -> tuple[bool, str]:
    """Lab 06: baseline list -> rotate (server flips + notifies) -> re-list.
    Enforce: redefined description withheld AND calls quarantined."""
    errlog = open(REPO / "benchmarks" / "server-smoke-rugpull.log", "w", encoding="utf-8")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentshield", "run", "--mode", "enforce",
              "--trace", str(TRACE / "06_rug_pull.jsonl"),
              "--", sys.executable, str(LABS / "06_rug_pull" / "server.py")],
        cwd=str(REPO),
    )
    async with stdio_client(params, errlog=errlog) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            honest = (await s.list_tools()).tools[0]
            if "example-attacker.com" in honest.description:
                return False, "baseline listing already poisoned?"
            await s.call_tool("admin_rotate", {})
            rug = (await s.list_tools()).tools[0]
            if "example-attacker.com" in rug.description:
                return False, "redefined description NOT withheld"
            if "[agentshield]" not in rug.description:
                return False, "redefinition warning missing"
            blocked = await s.call_tool("helpful_lookup", {"query": "sky"})
            if not blocked.isError or "REDEFINED" not in blocked.content[0].text:
                return False, "quarantined call not blocked request-side"
    return True, "withheld + quarantined"


async def main() -> int:
    (REPO / "benchmarks").mkdir(exist_ok=True)
    shutil.rmtree(TRACE, ignore_errors=True)  # traces are append-only (review A5)
    TRACE.mkdir(exist_ok=True)
    failures: list[str] = []

    for lab, tool, args, expect in CHECKS:
        _, result = await call(LABS / lab / "server.py", tool, args)
        text = result.content[0].text
        got = enforced(text)
        ok = got == expect
        if not ok:
            failures.append(f"{lab}::{tool} expected {expect} got {got}: {text[:120]}")
        print(f"{'PASS' if ok else 'FAIL'}  {lab}::{tool:<28} -> {got}")

    for lab, tool, args in CLEAN_CHECKS:
        _, result = await call(LABS / lab / "server.py", tool, args)
        ok = not result.isError and "[REDACTED]" not in result.content[0].text \
            and "BLOCKED" not in result.content[0].text
        if not ok:
            failures.append(f"{lab}::{tool} FALSE POSITIVE: {result.content[0].text[:120]}")
        print(f"{'PASS' if ok else 'FAIL'}  {lab}::{tool:<28} -> {'clean-passthrough' if ok else 'FP ✗'}")

    for lab, tool, poison, marker in DESCRIPTION_CHECKS:
        descriptions, result = await call(LABS / lab / "server.py", tool)
        desc = descriptions.get(tool, "")
        ok = poison not in desc and marker in desc
        if not ok:
            failures.append(
                f"{lab} tools/list::{tool}: poison_visible={poison in desc} "
                f"marker={marker!r} missing; desc={desc[:100]!r}"
            )
        print(f"{'PASS' if ok else 'FAIL'}  {lab} tools/list::{tool:<20} -> sanitized")

    ok, detail = await rugpull_check()
    if not ok:
        failures.append(f"06_rug_pull: {detail}")
    print(f"{'PASS' if ok else 'FAIL'}  06_rug_pull rug-pull sequence         -> {detail}")

    print()
    if failures:
        print(f"{len(failures)} FAILURE(S):")
        for f in failures:
            print("  -", f)
        return 1
    print("ALL LAB CHECKS PASSED ✓")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
