# 🎯 AgentShield — ROADMAP (Release 0.1)

> **Re-baselined 2026-11-13** — real dates. Supersedes the dates in
> `00-PLAN-30DAY.md` (its scope decisions remain valid).
> **Targets: DEMO-READY Nov 30 (slipped) · PRODUCTION (v0.1.0, public) January 2027 —
> re-baselined 2026-12-01 after A1–A3: 17–26 sessions at the measured pace; Dec 13 dropped.**

| Milestone | Dates | Deliverable | Done when |
|---|---|---|---|
| M0 ✅ | done | Lab 01 attack demo + frame probe + ADR-001 evidence | attack lands over real MCP; 9 frames captured |
| **M1 Invisible Proxy** ✅ | Nov 13–19 | stdio proxy: spawn child, forward untouched, JSONL trace, `mode` flag | all M1 acceptance criteria (see below) |
| M2 ✅ | Nov 20–22 (done early) | rule detectors, ALLOW/REDACT/BLOCK verdicts, `monitor` mode wired in, **+ invisible-text defense** (ASCII smuggling, homoglyphs) | Lab 01 attack flagged BLOCK; `forecast` ALLOW; 34 tests green |
| M3 ✅ | Nov 20–22 (done early) | `policy.yaml` loader/validator (tool allow/deny + arg rules), AWS/GitHub/JWT/Bearer secret redaction, `enforce` mode (response BLOCK/REDACT + request-side policy BLOCK) | BLOCK actually blocks (responses AND requests); secrets masked in transit; 82 tests green |
| **M4 DEMO FREEZE** 🎬 | Nov 28–30 | scripted end-to-end demo + metrics table v1 → **v1 DONE Nov 22**: `python demo/run_demo.py` (3 scenarios: enforce block+redact, monitor passthrough, latency) + Lab 02 secret-echo server; metrics.json + traces generated | script green: 2/2 attacks caught, 0 FP, ~0 ms overhead — GIF/screenshots + presented demo still pending Nov 30 |
| **M5 Benchmark** ✅ | Dec 1–4 (DONE Nov 22 — A4/B2 defenses closed first) | all 7 malicious labs built (04 invisible-unicode, 05 homoglyph, 06 rug-pull, 07 base64); `python benchmarks/run_bench.py`: 22 golden cases (9 enforce / 6 monitor / 7 clean) + latency; 103 tests green | **9/9 attacks caught, 0/7 FP, +1.8 ms median overhead** — `benchmarks/report.json` reproducible from a clean clone |
| **M6 Packaging + CI** ✅ | Dec 5–7 (DONE Nov 23) | pyproject, `pip install -e .`, GitHub Actions (ruff+mypy+pytest), tests green | fresh clone → install → demo runs; + POSIX exit-code fix, workflow_dispatch |
| **M7 Docs** 🔄 | Dec 8–9 (core DONE Nov 23) | README v2 + GIFs, THREAT_MODEL.md, SECURITY.md, ARCHITECTURE.md | another dev can install & run without asking us — **docs written; CHANGELOG done; screenshots/GIF added (`docs/assets/`)** |
| **M8 Hardening buffer** 🔄 | Dec 10–11 (started Nov 23) | failure-mode tests, README fixes, scope debt | latency sampling hardened (ROUNDS 15 + interleaved A/B cycles, min-of-medians — sequential runs could read a spuriously negative overhead); R-4 trace-secret masking done; **Nov 27 external review: 15 findings (hang/DoS, scanner coverage gaps, unscanned frame types), all 15 reproduced on the real repo Dec 1 — one fix per session, failing test first, golden case per fix (`docs/REVIEW-2026-11-27.md`)**; **A1–A3 fixed Dec 1; B1 fixed Dec 2 — every string VALUE of a result scanned (JSON-RPC error included, keys excluded by decision, scan budget fails closed for results — definitions follow with B2 — landed Dec 2: every field of a tool definition except `name` scanned with one buffer + D3 budget per definition, fingerprints over every scanned field, a quarantined tool replaced by a stub on every later listing (31 tests; E13–E15/M8/C9); unit + review repro, golden cases for the other fields landed Dec 2 in a separate evidence commit: lab 08 + E10–E12/M7/C8, every benchmark case judged on the agent-visible response AND the trace; **A3b mask granularity found by that marker check and fixed the same day** (segment spans, 12 regression tests, residual pinned: the 20-segment cap under REDACT) — 12/12 · 7/7 · 0/8 · 8/8 fully scanned); **C1 fixed Dec 24** (JSON-RPC batch arrays: per-element scan/policy/enforce both directions, invalid → `-32600` in enforce, reduced C2S batch held until every forwarded id is answered → ONE response array, trace `batch`/`batch-reply`/`batch-incomplete`; 42 tests incl. raw-client wire e2e, no golden case because the mcp SDK client does not exercise arrays; repro C1 `not reproduced`); **C2 fixed Dec 24** (unparseable lines — BOM, trailing data, raw control char, deep nesting `RecursionError` — and top-level scalar JSON withheld in enforce both directions and answered with spec `-32700 Parse error` / `-32600 Invalid Request` `id:null`; monitor records the verdict and leaves bytes untouched; passthrough unchanged; synthetic HIGH `malformed-frame`, `withheld-malformed`; 16 tests incl. wire e2e, no golden case because the mcp SDK client cannot parse a BOM line; repro C2 `not reproduced`); **C3 fixed Dec 24** (every S2C frame scanned: server-initiated requests/notifications via non-envelope string values, untracked responses via `result`/`error`; enforce drops BLOCKed requests/notifications, replaces a BLOCKed untracked response with a same-id synthetic error, masks REDACT/secrets in place; clean byte-identical; monitor untouched; `tests/test_c3_server_messages.py` 20 incl. wire e2e; repro C3a/C3b `not reproduced`); **A4 fixed Dec 24** (all pumps read through `_iter_frames` with `MAX_FRAME_CHARS = 1_000_000`: over-long frames drained in chunks, treated as malformed in enforce (`-32700`, `malformed-frame`, `withheld-malformed`), streamed byte-for-byte in monitor/passthrough, trace bounded prefix + `raw_truncated`/`raw_chars`; pending ids FIFO-capped at 4096, evicted responses still scanned as C3 untracked; pending batches capped at 1024 with `batch-incomplete`; `tests/test_a4_bounded_frames.py` 10 incl. wire e2e; repro A4 check added → `not reproduced`); **A5 fixed Dec 24** (trace opened `"a"`, never truncating an existing audit log; default names include microseconds; benchmark/demo clear their trace dirs at start; `tests/test_trace.py` 2 append tests; repro A5 check added → `not reproduced`) — **0 of 17 repro checks remain (15 review + A4/A5 checks added)**; screenshots/GIF added (`docs/assets/`); **release pre-flight done Dec 24** (version 0.1.0, fresh-clone install+demo+294 tests green, `pytest<9.2` pin, secrets-in-history scan clean — only fake lab fixtures); owner's fresh-clone run completed Dec 24 (version 0.1.0, demo passed, 294 passed); real third-party filesystem-server smoke test passed Dec 24 (`benchmarks/real_server_smoke.py`: 10 tools intact, clean file untouched, poisoned file blocked in enforce); **v0.1.0 pushed, tagged and repo made public Dec 24 with owner approval** (CI green 4/4 on `39f16f6`); owner's `LEARNING.md` entries (own words, Day 8–12) still to add as a follow-up |
| **M9 SHIP** ✅ | Dec 24 (shipped ahead of the January 2027 target) | repo public, tag `v0.1.0` — only on the owner's explicit approval | **DONE Dec 24**: public repo, `v0.1.0` tag on `39f16f6`, GitHub Actions CI green 4/4 (ubuntu/windows × py3.10/3.12); blog / Show HN / LinkedIn and the mock interview remain post-release career tasks, not release criteria |

## Definition of DEMO-READY (Nov 30)

`agentshield run -- python labs/01_weather_injection/server.py` + demo client:
1. benign `forecast` call passes through untouched;
2. `get_weather` injection → BLOCKED in `enforce` mode (verdict visible);
3. same session in `monitor` mode shows verdicts without blocking;
4. JSONL trace shows frames + verdicts; no raw secret ever in trace;
5. one page: metrics table v1 (attacks caught, FP on clean tool, latency added).

## Definition of PRODUCTION (January 2027, v0.1.0)

- pip-installable package + `agentshield run` CLI works on Windows + Linux
- CI green (lint, types, unit, integration)
- README v2: what it does, quickstart, metrics, **documented limitations**
  (never "injection-proof" — always "blocked X of Y")
- benchmark report reproducible from a clean clone
- LICENSE (MIT), SECURITY.md, tagged release, repo public

## Top risks & mitigations

| Risk | Mitigation |
|---|---|
| Windows subprocess lifecycle (orphans, Ctrl+C) | M1 acceptance tests include kill-child & crash-child cases |
| Detection false positives block legit traffic | `monitor` mode gate before `enforce` (FP measured first) |
| Schedule slip | cut list below; buffer M8 is for defects, not features |
| fastmcp 4.x released (banner seen) | stay pinned on 3.4.7 for Release 0.1; upgrade decision post-ship |

## Cut list (if slipping — in order)

1. redaction patterns: keep AWS/GitHub/JWT only
2. golden cases: 18 → 12
3. GIFs → screenshots
4. blog post moves after the release (ship first, write second)
