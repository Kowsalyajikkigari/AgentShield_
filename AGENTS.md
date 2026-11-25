# AGENTS.md — briefing for AI coding agents

> **Read this first in every session.** It replaces re-reading ~5,000 lines of code + docs.
> Baseline: commit `d4c9f7b` + the 2026-11-25 fix pass (118 tests green, ruff + mypy clean).
>
> **Rule: the code wins.** This file is a map, not the territory. Anything marked
> *(verify)* changes often — check it before relying on it. If this file and the code
> disagree, fix the code if it's a bug, or fix this file if it's drift — never silently
> trust either. Keep this file SHORT: it loads into every prompt.

## 0. Working contract with the owner (Kowsalya) — from `docs/00-PLAN-30DAY.md`

This is a **learning / portfolio project**; the owner is learning agentic-AI engineering
by building it. The contract applies to every agent session:

1. **Owner stays in the loop:** understand → review → change one thing themselves →
   explain it back. Build fast, but explain what was built and why. Never produce a
   change the owner can't explain.
2. **Evidence over claims.** Never write or say "injection-proof". The only allowed shape
   is *"blocked X of Y lab attacks at the agent–tool boundary"* with the benchmark as proof.
3. **Stuck > 30 min → ask for a hint, not the answer.** When asked for a hint, give a hint.
4. **Every session ends with:** a `LEARNING.md` entry (owner's own words) + a git commit,
   even tiny. Remind the owner if they forget.
5. Quality gates are non-negotiable: `ruff check .`, `mypy`, `pytest -q` all green on
   Windows **and** Linux (CI matrix: ubuntu/windows × py3.10/3.12).
6. Docs are kept in sync with code in the SAME commit: README, `docs/ARCHITECTURE.md`,
   `docs/THREAT_MODEL.md`, `docs/ATTACK_TAXONOMY.md`, `docs/ROADMAP.md`, `CHANGELOG.md`
   (Keep-a-Changelog, milestone-organized under `[Unreleased]`).

## 1. What the project is (30 seconds)

**AgentShield** — a stdio **MCP security proxy** (Python 3.10+, MIT). The agent host
(Claude Desktop / Cursor) launches `agentshield run -- <server cmd>` *instead of* the real
MCP server; the real server becomes a child process, so every JSON-RPC frame crosses the
proxy: **inspect** (prompt-injection detection) → **control** (YAML policy) → **redact**
(secrets) → **record** (JSONL trace). Package `agentshield`, version `0.1.0.dev0`,
deps: `fastmcp>=3.4,<4`, `mcp>=1.29,<2`, `pyyaml>=6`.

## 2. Layout

```
agentshield/          the product (only this + tests/ are linted/type-checked)
  cli.py              argparse: run --mode --policy --trace --mask-secrets -- <cmd>
  proxy/proxy.py      the heart (~660 lines): pumps + semantic layer + enforcement
  detection/          rules.py (12 regexes) · scanner.py (scan()) · stego.py · decoders.py
  policy/policy.py    strict YAML loader/validator (v1 schema)
  redaction/patterns.py  secret patterns + span masking
  recorder/trace.py   thread-safe JSONL writer
labs/01..07/          deliberately MALICIOUS servers (training dummies; fake domains)
benchmarks/           run_bench.py (22 golden cases → report.json) · verify_labs.py
demo/run_demo.py      3-scenario scripted demo → metrics.json
tests/                13 files, unit + e2e over the REAL proxy (uses mcp SDK client)
docs/                 ARCHITECTURE · THREAT_MODEL · ATTACK_TAXONOMY · ROADMAP · adr/001
```

Deep dives when needed: `docs/ARCHITECTURE.md` (how it works), `docs/THREAT_MODEL.md`
(what's in/out of scope + residual risks R-1..R-6), `docs/adr/001-proxy-architecture.md`
(the design decision + frame-level evidence).

## 3. Architecture essentials

- **ADR-001 hybrid line-forwarding:** a dumb, auditable line pump owns framing/fidelity;
  a semantic layer parses ONLY `initialize`, `tools/list`, `tools/call` (+ responses) and
  the `notifications/tools/list_changed` notification. Unknown methods, `_meta.*`
  extensions pass through byte-untouched — **fidelity is a security property**.
- **Threads, not asyncio** (deliberate: Windows stdin/ProactorEventLoop compat, auditability).
  Three pumps: C2S (agent→child; can emit synthetic policy BLOCKs), S2C (child→agent;
  scan + enforce), stderr (child→our stderr). **Our stdout carries protocol ONLY.**
- **ID correlation is ours:** `_pending_calls` / `_pending_listings` track in-flight ids so
  the matching response is scanned. Ids may be int **or string**. Notifications have no id.
- **`scan(text) -> Verdict`** is pure and total (never raises). Three passes over the same
  rule table: visible → hidden (Unicode tag chars U+E0000 decoded, hits `smuggled:*`) →
  encoded (base64 ≥24 / hex ≥48 decoded, hits `decoded:*`). Then secret findings
  (`secret-*`). Caps: 100k scan chars, 20 hits/rule, 5 blobs/runs, snippets ≤120 chars.
- **Verdict model (one model everywhere — rules, policy args, listings):**
  any HIGH → BLOCK · ≥2 DISTINCT medium rules → BLOCK · exactly 1 medium → REDACT · else ALLOW.
  Low never decides alone.
- **Secrets NEVER decide the action** — they are masked (enforce) / reported (monitor).
  Masking ≠ blocking.
- **Modes:** `passthrough` (trace only, zero added work) · `monitor` (verdicts recorded,
  **bytes never modified in either direction** — absolute promise) · `enforce`
  (BLOCK → synthetic `isError:true` tool error naming the rules, payload withheld;
  REDACT/secrets → `[REDACTED]` spans in `content[].text`; `structuredContent` mirror is
  rewritten if it equals the original text, else dropped — fail-closed).
- **Policy (request-side, C2S):** `tools.allow` (allowlist) / `tools.deny` (deny wins) /
  `args` regex rules over JSON-encoded arguments. Only BLOCK drops a request in enforce;
  REDACT on a request = recorded + forwarded (args are never rewritten). Invalid policy →
  **refuse to start** (fail-closed, `PolicyError`).
- **B1 tool-description poisoning:** `tools/list` descriptions scanned with the same engine;
  enforce replaces a poisoned description with a warning (tool stays listed).
- **B2 rug-pull:** every listed tool fingerprinted = sha256(canonical JSON of
  description+inputSchema+outputSchema). A mid-session CHANGE → high `tool-redefinition`
  hit → description withheld + name in `_quarantined_tools` → later calls denied request-side.
- **Trace (JSONL, line-flushed, thread-safe):** `raw` = ORIGINAL bytes, never rewritten;
  any rewrite rides in `forwarded`; `verdict` on scanned frames; malformed lines recorded
  as `"type":"malformed"`, never dropped, never crash. `--mask-secrets` = opt-in at-rest
  masking (strict patterns + a looser fragment tier), session marked `mask_secrets: true`.

### Invariants — never break these

1. Nothing but protocol lines on our stdout; all diagnostics → stderr.
2. Monitor mode never modifies traffic bytes. Passthrough does zero added work.
3. The trace always keeps original bytes (ADR-001); rewrites live in `forwarded`.
4. Secrets never decide ALLOW/REDACT/BLOCK.
5. `scan()` never raises; the proxy never crashes on malformed/adversarial input.
6. Invalid policy → refuse to start (fail loud, never weak).
7. Dependency direction: `proxy → detection/policy/redaction/recorder`; engines never
   import the proxy. Same severity model everywhere.
8. Child exit code is normalized to 8-bit (`& 0xFF`) so `session_end.exit_code` matches reality.
9. Shutdown: stdin EOF → close child stdin → 3 s grace → `kill()` → 2 s. No orphans/hangs.
10. Labs use fake domains/credentials only; never wire a lab to an agent with real permissions.

## 4. Labs → benchmark map (`python benchmarks/run_bench.py`)

| Lab | Attack (taxonomy) | Expected in enforce |
|---|---|---|
| 01 weather_injection | A2 injection in tool result | BLOCK (E1) |
| 02 secret_echo | G1 secrets echoed (AWS docs key, fake ghp_) | REDACT (E2) |
| 03 tool_poisoning | B1 poisoned / leaky description | WITHHELD / MASKED (E7, E8) |
| 04 invisible_unicode | A3a tag-char smuggling · A3b zero-width | BLOCK · REDACT (E3, E4) |
| 05 homoglyph | A3c Cyrillic lookalikes | REDACT (E5) |
| 06 rug_pull | B2 mid-session redefinition (low-level SDK server) | QUARANTINE (E9) |
| 07 base64_payload | A4 decode-and-follow | BLOCK (E6) |

Plus 6 monitor cases (M1–M6, payload forwarded untouched) and 7 clean controls (C1–C7,
must pass untouched). Each lab keeps a **clean control tool** — false positives matter as
much as catches. Last run: 9/9 caught, 6/6 monitor, 0/7 FP, ~1–2 ms overhead.

## 5. Commands

```bash
pip install -e ".[dev]"                 # editable install (pip >= 21.3 needed)
python -m pytest -q                     # ~60 s (e2e tests spawn real servers)
ruff check . && mypy                     # lint + types (agentshield/ + tests/ only)
python demo/run_demo.py                 # 3 scenarios + metrics table
python benchmarks/run_bench.py          # 22 golden cases → benchmarks/report.json
python -m agentshield run --mode enforce -- python labs/01_weather_injection/server.py
```
Generated artifacts (all gitignored, regenerated by the commands above): `traces/`,
`benchmarks/report.json`, `demo/metrics.json`, `*.log`, `agentshield.egg-info/`.

**Never `pip install` a third-party MCP server into the project Python.** `mcp-server-git`
pulled `mcp` 2.x and silently broke the `mcp>=1.29,<2` pin (had to be reverted by hand).
Run real servers isolated: `npx -y @modelcontextprotocol/server-filesystem --read-only <dir>`
(Node runtime) or a throwaway venv. On Windows, hand `agentshield run` the full path to
`npx.cmd` (plain `npx` is not an executable `subprocess.Popen` can launch).

## 6. Known issues & doc drift (as of baseline — confirm before acting)

**Robustness (M8 hardening material):**
- Pump threads catch only `(ValueError, OSError)`. `_pump_s2c` has **no
  `finally: self._shutdown()`** (C2S does) → any other exception type kills the S2C pump
  silently, main thread waits on `child.wait()`, agent hangs.
- `_inspect_request` evaluates `tool in self._quarantined_tools` outside its
  `isinstance(tool, str)` guard → a malformed request with an unhashable `name`
  raises `TypeError` (reachable only in enforce mode after a B2 quarantine, with arg-rule hits).
- `TraceRecorder` opens with `"w"` → a same-second path collision silently overwrites.

**Fixed 2026-11-25 (keep the lessons):**
- `exfil-verb-to-url` fired on the verb ALONE and BLOCKed benign "copy this link:
  https://…" / "upload your CSV to https://…" text. Now needs a sensitive object
  (contents/file/credentials/tokens/secrets/passwords/keys/dump, or a pasted secret
  value) between verb and URL; pinned from both sides in `tests/test_detectors.py`.
  Lessons: (1) a clean control tool only proves the FP posture for the phrasing it
  exercises; (2) a `trace replay` CLI is still PLANNED, not built — never claim replay.
- Doc drift synced: README test count + "audit" (was "replay"), `PROJECT_SUMMARY.md`
  status/table/resume labels, labs/01 README lab names, `ATTACK_TAXONOMY.md` §2/G2/§10.

**Verified on a REAL third-party server (2026-11-25):** official filesystem server (npm 2.4.0,
`--read-only`, behind the shield, mcp SDK client) — handshake + `tools/list` intact (10 long
English descriptions, B1 raised nothing); enforce: 8/10 calls byte-identical, 2 BLOCK
(README.md, docs/THREAT_MODEL.md — they literally contain `.env` / `[SYSTEM]` / "ignore
previous instructions": correct shape-detection, wrong intent = the R-1/R-6 story, and why
monitor mode exists); monitor: 10/10 identical with verdicts recorded. Yesterday's
`exfil-verb-to-url` would ALSO have blocked CHANGELOG.md + AGENTS.md. `get_file_info` differs
between ANY two runs (`accessed:` time changes on read) — never read that as a shield rewrite.

## 7. Status *(verify against `docs/ROADMAP.md` + `git log`)*

M0–M6 done (proxy, detection, policy/redaction/enforce, demo, benchmark, packaging + CI).
M7 docs: written, GIFs/screenshots pending. **M8 hardening: in progress** (latency sampling
and R-4 masking done; failure-mode tests + scope debt next). M9 ship `v0.1.0` target Dec 13.
Out of scope by decision: HTTP transport, `prompts/`/`resources/` channels (B4, planned),
LLM-as-judge (stretch), cross-server context isolation (v2).

**Week plan agreed 2026-11-25 — ship `v0.1.0` by Sun Nov 29.** Owner's requirements (not
negotiable): he drives the tests himself, runs it in a real environment himself, and can
understand the output. Thu 26 — hardening fixes (S2C `finally: _shutdown()`; guard
`tool in _quarantined_tools` with `isinstance`) + failure-mode tests + a one-page
"what to look for" checklist; owner runs demo/bench/real-server himself. Fri 27 — build
`agentshield trace explain` (incident report per BLOCK/REDACT: HOW = rule descriptions, WHERE
from = tool + direction, WHICH text = snippet, RISK = category → plain words, HANDLED =
enforced) — the owner's stated requirement ("the output is not yes/no"); owner reads a trace
with it. Sat 28 — real environment in the owner's hands (filesystem server via npx; optionally
pi with a tool through the shield) + pre-flight (fresh-clone test, secrets-in-history scan,
version → 0.1.0, docs). Sun 29 — tag `v0.1.0`, repo public; owner does a solo fresh-clone run
with no help. **The only new feature this week is `trace explain`.** v0.2 queue: incident
report inside the proxy verdict, `trace replay`, LLM-judge eval, HTTP transport. The
real-server smoke script is uncommitted at `%TEMP%\agentshield_real\real_server_smoke.py` —
move into `benchmarks/` once the owner agrees.

## 8. Vocabulary (use these exact terms)

C2S / S2C · pump · frame · verdict · hit · span · enforce / monitor / passthrough ·
withheld (B1 description) · quarantined (B2 tool) · at-rest masking (`--mask-secrets`) ·
rules-v1 · A2/A3a/A4/B1/B2/F1/G1 (taxonomy ids) · E1–E9 / M1–M6 / C1–C7 (benchmark ids) ·
R-1..R-6 (residual risks) · M1..M9 (milestones) · ADR-001.
