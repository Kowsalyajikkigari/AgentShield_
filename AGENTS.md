# AGENTS.md — briefing for AI coding agents

> **Read this first in every session.** It replaces re-reading ~5,000 lines of code + docs.
> Baseline 2026-12-24 (after C3 + A4 + A5): 294 tests green, ruff + mypy clean;
> benchmark 32 cases, every one judged on the agent-visible view AND the trace: 15/15 enforce ·
> 8/8 monitor · 0/9 FP · 9/9 fully scanned (residual: under REDACT, >20 separate hidden segments
> leave the tail — the per-rule cap). Review 2026-11-27: 0 of 17 repro checks remain (15
> review checks + A4/A5 added Dec 24); A4/A5 confirmed and fixed Dec 24 with their own tests
> (`tests/test_a4_bounded_frames.py`, `tests/test_trace.py`).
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
(secrets) → **record** (JSONL trace). Package `agentshield`, version `0.1.0`,
deps: `fastmcp>=3.4,<4`, `mcp>=1.29,<2`, `pyyaml>=6`.

## 2. Layout

```
agentshield/          the product (only this + tests/ are linted/type-checked)
  cli.py              argparse: run --mode --policy --trace --mask-secrets -- <cmd>
  proxy/proxy.py      the heart (~1600 lines): pumps + semantic layer + enforcement + batches
  detection/          rules.py (12 regexes) · scanner.py (scan()) · stego.py · decoders.py
  policy/policy.py    strict YAML loader/validator (v1 schema)
  redaction/patterns.py  secret patterns + span masking
  recorder/trace.py   thread-safe JSONL writer
labs/01..08/          deliberately MALICIOUS servers (training dummies; fake domains)
benchmarks/           run_bench.py (32 golden cases → report.json; each case judged on what the
                      agent can read + the proxy's own trace) · verify_labs.py
demo/run_demo.py      3-scenario scripted demo → metrics.json
tests/                17 files, unit + e2e over the REAL proxy (mcp SDK client; C1 batches
                      and C2 malformed lines also over a raw client)
docs/                 ARCHITECTURE · THREAT_MODEL · ATTACK_TAXONOMY · ROADMAP · adr/001
```

Deep dives when needed: `docs/ARCHITECTURE.md` (how it works), `docs/THREAT_MODEL.md`
(what's in/out of scope + residual risks R-1..R-8), `docs/adr/001-proxy-architecture.md`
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
  the matching response is scanned. Ids may be int **or string** — and are attacker-chosen,
  so the sets hold `_id_key(rid)` keys, never raw ids (a list/dict/bool id must neither crash
  the lookup nor alias another call; review A2). Notifications have no id.
- **`scan(text) -> Verdict`** is pure and total (never raises). Three passes over the same
  rule table: visible → hidden (Unicode tag chars U+E0000 decoded, hits `smuggled:*`) →
  encoded (base64 ≥24 / hex ≥48 decoded, hits `decoded:*`). Then secret findings
  (`secret-*`). Caps: 100k scan chars, 20 hits/rule, 5 blobs/runs, snippets ≤120 chars.
  Segment rules (`SEGMENT_RULES` = `invisible-unicode` only, Dec 2): one finding per
  whitespace-bounded run, first→last invisible char — a lone char is a segment of one.
- **Verdict model (one model everywhere — rules, policy args, listings):**
  any HIGH → BLOCK · ≥2 DISTINCT medium rules → BLOCK · exactly 1 medium → REDACT · else ALLOW.
  Low never decides alone.
- **Secrets NEVER decide the action** — they are masked (enforce) / reported (monitor).
  Masking ≠ blocking.
- **Modes:** `passthrough` (trace only, zero added work) · `monitor` (verdicts recorded,
  **bytes never modified in either direction** — absolute promise) · `enforce`
  (BLOCK → synthetic `isError:true` tool error naming the rules, payload withheld — an
  `error` frame becomes a synthetic JSON-RPC error, code −32603, same shape; REDACT/secrets
  → `[REDACTED]` spans in the field where they occur; `structuredContent` is kept and
  masked, never dropped).
- **B1 result coverage (Dec 2, owner decisions D1–D5):** `_payload_leaves` walks every
  string VALUE of `result`/`error` (NOT keys, NOT the envelope, NOT image/audio `data`);
  identical strings are scanned once but masked in every occurrence; `where` (field path)
  is set only on hits outside `content[].text` (content hits keep the 5-key shape); a
  repeated string adds `also_in` (the other addresses, capped) so the record never hides
  a multi-location finding. A
  payload over the 100 k scan budget is never an ALLOW: HIGH `scan-budget-exceeded` →
  monitor records BLOCK, enforce withholds (fail closed). A tool DEFINITION over the budget
  fails closed the same way since B2 (Dec 2); request-side args: deferred.
- **Policy (request-side, C2S):** `tools.allow` (allowlist) / `tools.deny` (deny wins) /
  `args` regex rules over JSON-encoded arguments. Only BLOCK drops a request in enforce;
  REDACT on a request = recorded + forwarded (args are never rewritten). Invalid policy →
  **refuse to start** (fail-closed, `PolicyError`).
- **C1 batches (Dec 24):** a JSON ARRAY line is a batch. Every object element gets the
  single-frame treatment; non-object elements are INVALID (recorded in `verdict.elements`
  with `index`/`type`/`id`/`action`/`invalid`/`scanned_chars`/`truncated`; a string is
  scanned for the record; enforce replaces with spec `-32600` with `id: null`; nested arrays
  are NOT recursed). C2S enforce: local replies (policy BLOCK / invalid) are HELD in a
  `_PendingBatch` and merged with the server's answers into ONE response array once every
  forwarded id is answered (`_id_batch` keyed `_id_key`; first registration wins); an
  all-local batch gets one local array; shutdown drops an incomplete batch and records
  `batch-incomplete`; the combined array is traced as `type:"batch-reply"` with `batch`.
  S2C arrays: per-element scan/enforce, `verdict.elements` + hits tagged `element`, action =
  `_strongest` of ELEMENT actions (two one-rule REDACT elements stay REDACT, never
  `decide(all hits)`); clean batch byte-identical; monitor untouched. Held S2C lines release
  non-awaited elements as their OWN single messages (outbox) before completed arrays.
  Passthrough untouched; all-empty/clean single frames keep `_inspect_request`'s exact path.
- **C2 malformed lines (Dec 24):** a line `json.loads` rejects (leading BOM, trailing data,
  raw control char, deep nesting → `RecursionError`) or parses to a scalar — neither object
  nor batch — is never forwarded in enforce: S2C gets the spec's error with `id:null` (`-32700`
  Parse error for unparseable, `-32600` Invalid Request for a scalar), C2S gets the same local
  reply and is dropped before the server. Verdict: action BLOCK, synthetic HIGH
  `malformed-frame` hit, raw text still scanned for the record (same caps; content hits +
  secrets), `enforced:"withheld-malformed"`; trace `raw` keeps the original bytes and
  `forwarded` is the replacement. Monitor records the same verdict and leaves every byte
  untouched; passthrough zero added work; `RecursionError` caught in every parse path and in
  `_describe` (never-crash).
- **C3 server-initiated frames (Dec 24):** every S2C frame is scanned. `_frame_leaves` walks
  every string VALUE of a request/notification's non-envelope fields (`params` + extensions;
  `jsonrpc`/`id`/`method` excluded; keys are addresses; binary `data` skipped); untracked
  responses (unknown/duplicate id, initialize `instructions`) use `_payload_leaves`
  (`result`/`error`). Same engine and 100 k fail-closed budget; hits carry `where` paths.
  Enforce: BLOCK request → dropped (`withheld-request`); BLOCK notification / id-less object
  → dropped (`withheld-notification`); BLOCK untracked response → synthetic JSON-RPC error
  same id (`blocked`); REDACT/secrets → masked in place (`redacted`); clean frames
  byte-identical; frames with no string values get no verdict (`notifications/tools/list_changed`
  keeps its B2 note). A request whose id collides with a pending call never consumes it.
  In batches blocked request/notification elements are dropped (all-blocked → nothing
  written), untracked responses become same-id synthetic errors; monitor untouched;
  passthrough zero added work. `tests/test_c3_server_messages.py` (20 incl. wire e2e).
- **B1 + review-B2, tool definitions:** every string VALUE of a tool definition except `name`
  (title, annotations, inputSchema/outputSchema text incl. nested property descriptions,
  enum/default strings, `_meta`, `icons`) is ONE scanned buffer per definition, same engine,
  same 100 k budget (D3 fail-closed → `withheld-budget`: blanked + message, tool stays
  listed). Enforce withholds every hit-bearing field (`withheld-description` keeps the
  historical message, others `withheld-metadata`), masks REDACT/secrets in place
  (`redacted-metadata`); a string in several fields is withheld in every copy; `name` is
  never scanned or rewritten (a hostile NAME is a residual). Hits cite `<tool>.<path>`, by
  position when the name is not a plain identifier.
- **B2 rug-pull:** every listed tool fingerprinted = sha256(canonical JSON of every scanned
  field — description, title, annotations, inputSchema, outputSchema, `_meta`, `icons`; never
  `name`). A mid-session CHANGE → high `tool-redefinition` hit → the definition is replaced
  by the QUARANTINE STUB (name + REDEFINED warning as description + empty schema) on EVERY
  later listing, not only the first (the mcp client re-lists on its own after
  `tools/list_changed`; found via the metadata rug-pull golden case) + name in
  `_quarantined_tools` → later calls denied request-side.
- **A4 bounded reads & pending sets (Dec 24):** all three pumps read through `_iter_frames`
  (`readline(MAX_FRAME_CHARS + 1)`, cap 1,000,000 chars): a line over the cap is drained in
  bounded chunks, never buffered whole, and treated as malformed — enforce withholds it and
  answers `-32700` (`id:null`), `withheld-malformed` + `malformed-frame`; monitor and
  passthrough stream every byte through untouched (monitor records the verdict, passthrough
  no verdict). `_pending_calls`/`_pending_listings` are `_BoundedIdSet`s (FIFO cap 4096; an
  evicted id's response is still scanned as C3 untracked); `_pending_batches` is capped at
  1024 (oldest dropped and recorded `batch-incomplete`). Over-long frames are the ONLY trace
  exception: `raw` keeps a bounded prefix, `raw_truncated: true` + `raw_chars: <total>`.
- **A5 append-only trace (Dec 24):** `TraceRecorder` opens with `"a"` — an existing trace is
  never truncated; a collision appends a second `session_start`/`session_end` pair. Default
  trace names carry microseconds. `benchmarks/` + `demo/` clear their own trace dirs at start.
- **Trace (JSONL, line-flushed, thread-safe):** `raw` = ORIGINAL bytes, never rewritten;
  any rewrite rides in `forwarded`; `verdict` on scanned frames; malformed lines recorded
  as `"type":"malformed"`, never crash; when enforcement rewrites/withholds one, `raw` stays
  original and `forwarded` carries the spec error (C2). C1 adds record-level `batch` (on the
  held S2C frame), `"type":"batch-reply"` (the combined array) and `"type":"batch-incomplete"`
  (shutdown). `--mask-secrets` = opt-in at-rest masking (strict patterns + a looser fragment
  tier), session marked `mask_secrets: true`.

### Invariants — never break these

1. Nothing but protocol lines on our stdout; all diagnostics → stderr.
2. Monitor mode never modifies traffic bytes. Passthrough does zero added work.
3. The trace always keeps original bytes (ADR-001); rewrites live in `forwarded`. Only an
   over-long frame (> `MAX_FRAME_CHARS`, A4) keeps a bounded prefix, marked `raw_truncated`.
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
| 03 tool_poisoning | B1 poisoned / leaky description · review-B2 payload in title/annotations/schema (honest description) · a 120 k-char definition with the payload past the budget | WITHHELD / MASKED (E7, E8) · WITHHELD-metadata (E13) · WITHHELD-budget (E14) |
| 04 invisible_unicode | A3a tag-char smuggling · A3b zero-width | BLOCK (E3) · REDACT (E4) |
| 05 homoglyph | A3c Cyrillic lookalikes | REDACT (E5) |
| 06 rug_pull | B2 mid-session redefinition (low-level SDK server) · metadata-only redefinition (title/annotations change, description + schema identical) | QUARANTINE (E9) · QUARANTINE (E15) |
| 07 base64_payload | A4 decode-and-follow | BLOCK (E6) |
| 08 hidden_fields | A2 — the SAME payload as lab 01, honest text, hidden in `structuredContent` (review B1a) / embedded resource text (B1b) / `resource_link` description (B1c) | BLOCK ×3 (E10–E12) |

Plus 8 monitor cases (M1–M7 on tools/call, M8 on a tools/list frame: forwarded byte-for-byte
AND the trace verdict is the expected one — M7 cites `result.structuredContent.note`, M8 is
BLOCK + `scan-budget-exceeded` + `truncated`) and 9 clean controls (C1–C9: ALLOW, no hits,
`scanned_chars` ≥ every agent-readable string, definition listed with no warning/mask).
Each lab keeps a **clean control tool**.
Last run (Dec 2, 32 cases, trace-checked, after B2; pre-B2 tree with the SAME labs and script
in brackets): enforce **15/15** [12/15 — E13 metadata, E14 budget, E15 metadata rug pull fail];
monitor **8/8** [7/8 — M8 fails]; FP **0/9** [0/9]; fully scanned **9/9** [9/9]. Earlier that
day E4 read 11/12: a "pass" measured by "`[REDACTED]` present" while
`follow the zero-width text` stayed readable between per-character masks. Overhead reads
within run-to-run noise — don't quote a figure. **Scope:** 32 cases =
9 attacks + ONE A2 payload in 3 of the 4 review-B1 locations + 3 review-B2 definition cases
+ twins. No golden case for: a
JSON-RPC `error` frame (B1d — unit + review repro only), `resource_link` name/title,
REDACT/secrets in a hidden field, a hostile tool NAME, batches (C1 — in-process + raw-client
wire e2e in `tests/test_c1_batches.py` + review repro only; the mcp SDK client does not
exercise batch arrays), unparseable / scalar lines (C2 — `tests/test_c2_malformed_lines.py`,
16 tests incl. wire e2e + review repro; no golden case, the mcp SDK client cannot parse a BOM
line), server-initiated requests/notifications and untracked responses (C3 —
`tests/test_c3_server_messages.py`, 20 tests incl. wire e2e + review repro; no golden case,
the mcp SDK client does not exercise server-initiated requests/notifications), over-long
frames / pending caps (A4 — `tests/test_a4_bounded_frames.py`, 10 tests incl. wire e2e; the
mcp SDK client cannot produce an over-long frame without hanging its own parser) and
append-only traces (A5 — `tests/test_trace.py`, 2 tests).
The claim
stays "blocked X of Y lab attacks".

## 5. Commands

```bash
pip install -e ".[dev]"                 # editable install (pip >= 21.3 needed)
python -m pytest -q                     # ~60 s (e2e tests spawn real servers)
ruff check . && mypy                     # lint + types (agentshield/ + tests/ only)
python demo/run_demo.py                 # 3 scenarios + metrics table
python benchmarks/run_bench.py          # 32 golden cases → report.json (exit 0; a red case keeps it 1 by design)
python -m agentshield run --mode enforce -- python labs/01_weather_injection/server.py
```
Generated artifacts (all gitignored, regenerated by the commands above): `traces/`,
`benchmarks/report.json`, `demo/metrics.json`, `*.log`, `agentshield.egg-info/`.

**Never `pip install` a third-party MCP server into the project Python.** `mcp-server-git`
pulled `mcp` 2.x and silently broke the `mcp>=1.29,<2` pin (had to be reverted by hand).
Run real servers isolated: `npx -y @modelcontextprotocol/server-filesystem --read-only <dir>`
(Node runtime) or a throwaway venv. On Windows, hand `agentshield run` the full path to
`npx.cmd` (plain `npx` is not an executable `subprocess.Popen` can launch).

## 6. Known issues & doc drift (as of 2026-12-24 — confirm before acting)

**Robustness — single source: `docs/REVIEW-2026-11-27.md` (external read-only review, 15 findings).**
A1–A5 hang/DoS (S2C pump has no `finally: _shutdown()`; an unhashable `id`/`name` crashes a
pump; `tool in _quarantined_tools` unguarded; unbounded lines/pending sets; recorder opens
`"w"`) · B2 scanner coverage gap (`tools/list` content-scans only `description`) · C1–C3
frame types forwarded unscanned (batches, unparseable lines, server-initiated
requests/notifications). **A1 + A2 + A3 FIXED 2026-12-01** (`finally: _shutdown()` in
`_pump_s2c`; `_id_key()` for every id lookup; `is_quarantined` computed once behind the
string guard). **B1 FIXED 2026-12-02** (every string VALUE of `result`/`error`, D1–D5,
`tests/test_proxy_result_fields.py`; evidence landed Dec 2 in its OWN commit: lab 08 +
E10–E12/M7/C8, every benchmark case now judged on the agent-visible view AND the trace;
description-budget fail-closed → landed with B2); **B2 FIXED 2026-12-02** (every string of a
  definition except `name`, one buffer + D3 budget per definition, fingerprints over every
  scanned field, quarantine persists across listings — `tests/test_b2_tool_metadata.py`, 31
  tests; repro B2a–c "not reproduced"); **C1 FIXED 2026-12-24** (JSON arrays are batches in
  BOTH directions: per-element scan/policy/enforce, invalid elements → `-32600` in enforce,
  reduced C2S batches held until every forwarded id is answered so the agent gets ONE response
  array, S2C arrays scanned per element with `verdict.elements` / hits tagged `element`,
  strongest ELEMENT action, clean batch byte-identical, monitor untouched; `_PendingBatch` /
  `_id_batch` / `_outbox`; trace `batch` / `batch-reply` / `batch-incomplete` —
  `tests/test_c1_batches.py`, 42 tests incl. raw-client wire e2e; repro C1 "not reproduced");
  **C2 FIXED 2026-12-24** (unparseable lines — BOM, trailing data, raw control char, deep
  nesting `RecursionError` — and top-level scalar JSON are fail-closed in enforce BOTH
  directions: withheld and answered with spec `-32700` Parse error / `-32600` Invalid
  Request `id:null`; monitor records the verdict and leaves bytes untouched; passthrough
  zero added work; verdict has synthetic HIGH `malformed-frame` + raw text scanned for the
  record; trace `raw` original, `forwarded` replacement; `tests/test_c2_malformed_lines.py`,
  16 tests incl. wire e2e; repro C2 "not reproduced"); **C3 FIXED 2026-12-24** (every S2C
  frame scanned: server-initiated requests/notifications via `_frame_leaves` over non-envelope
  string values, untracked responses via `_payload_leaves`; enforce drops BLOCKed requests
  `withheld-request` / notifications `withheld-notification`, replaces BLOCKed untracked
  responses with a same-id synthetic JSON-RPC error `blocked`, masks REDACT/secrets in place
  `redacted`; clean byte-identical; monitor untouched; passthrough zero work; batches drop
  blocked request/notification elements; a request id never consumes a pending call;
  `tests/test_c3_server_messages.py`, 20 tests incl. wire e2e; repro C3a/C3b "not
  reproduced"); **A4 FIXED 2026-12-24** (`_iter_frames` bounded reads with cap
  `MAX_FRAME_CHARS = 1_000_000` in all pumps; over-long frames drained in chunks, treated
  as malformed — enforce withholds + `-32700 id null`, monitor/passthrough stream bytes
  untouched, trace `raw_truncated` + `raw_chars`; `_BoundedIdSet` FIFO cap
  `MAX_PENDING_IDS = 4096`, evicted responses still scanned via C3; `MAX_PENDING_BATCHES =
  1024` drops oldest as `batch-incomplete` — `tests/test_a4_bounded_frames.py`, 10 tests
  incl. wire e2e); **A5 FIXED 2026-12-24** (trace opened `"a"`, never truncating an existing
  audit log; default filename microseconds; `tests/test_trace.py`, 2 tests — benchmark/demo
  clear their own trace dirs at start). 0 of 17 repro checks remain; A4/A5 confirmed by
  our own repro and fixed Dec 24 (the review left them untested; their two checks were
  added to the script).
**A3b mask granularity — found Dec 2 by the benchmark marker check (not the review), FIXED
the same day** (`scanner._segments`: `invisible-unicode` findings are whitespace-bounded
segments, first→last invisible char; rule-specific by owner decision — no other rule, cap,
severity or masking-primitive change; `tests/test_a3b_mask_granularity.py`, 12 tests: 8 red
on the pre-fix tree, 4 controls). **Residual, pinned not hidden:** the cap counts segments,
so a REDACT verdict with >20 separate hidden segments leaves segments 21+ unmasked; a
word's first/last letter can survive if the attacker omits the joiners at its edges.
Intended same-class change: Trojan-Source digits between two bidi controls are masked
with them.
Repro note: the A1 line counts lines received, so it only flips when A2 lands. New gap seen
while fixing A1 (queue as **A1b**): the S2C pump records a frame only AFTER processing it, so
the frame that trips the pump is missing from the trace. The 15 script checks reproduced on
the real repo 2026-12-01; A4/A5 were untested by the review and confirmed by our own repro
2026-12-24 (pending set grew to 20,000; existing trace truncated):
`python benchmarks/review_repro_2026_11_27.py` → exit 0 none / 1 some / 2 control failed.
Fix order: A1 → A2 → A3 → B1 → B2 → C1 → C2 → C3 → A4 → A5, ONE per session, failing test
first, a benchmark golden case per fix (no golden case possible for A4/A5/C1–C3 — pinned by
tests + the review repro). Reproduce before fixing; never "fix" what didn't reproduce.

**Fixed 2026-11-25 (keep the lessons):**
- `exfil-verb-to-url` fired on the verb ALONE and BLOCKed benign "copy this link:
  https://…" / "upload your CSV to https://…" text. Now needs a sensitive object
  (contents/file/credentials/tokens/secrets/passwords/keys/dump, or a pasted secret
  value) between verb and URL; pinned from both sides in `tests/test_detectors.py`.
  Lessons: (1) a clean control tool only proves the FP posture for the phrasing it
  exercises; (2) a `trace replay` CLI is still PLANNED, not built — never claim replay.
- Doc drift synced: README test count + "audit" (was "replay"), `PROJECT_SUMMARY.md`
  status/table/resume labels, labs/01 README lab names, `ATTACK_TAXONOMY.md` §2/G2/§10.

**Verified on a REAL third-party server (2026-11-25, re-verified 2026-12-24 on the v0.1.0 code):**
official filesystem server (npm `@modelcontextprotocol/server-filesystem`, `--read-only`,
behind the shield, mcp SDK client). Dec 24 re-run via `python benchmarks/real_server_smoke.py`
(Node 24 / npx 12, Python 3.10, mcp client): handshake + `tools/list` intact (10 tools:
`read_text_file`, `list_directory`, `list_allowed_directories`, …); clean file read untouched
in monitor AND enforce; poisoned test file forwarded with BLOCK verdict in monitor (trace
recorded) and withheld with synthetic BLOCK tool error in enforce. Earlier Nov 25 run: 10 long
English descriptions, B1 raised nothing; enforce 8/10 calls byte-identical, 2 BLOCK
(README.md, docs/THREAT_MODEL.md — they literally contain `.env` / `[SYSTEM]` / "ignore
previous instructions": correct shape-detection, wrong intent = the R-1/R-6 story, and why
monitor mode exists); monitor 10/10 identical with verdicts recorded. `exfil-verb-to-url`
also blocked CHANGELOG.md + AGENTS.md. `get_file_info` differs between ANY two runs
(`accessed:` time changes on read) — never read that as a shield rewrite.

## 7. Status *(verify against `docs/ROADMAP.md` + `git log`)*

M0–M6 done (proxy, detection, policy/redaction/enforce, demo, benchmark, packaging + CI).
M7 docs: written; screenshots/GIF added under `docs/assets/` (linked from README).
**M8 hardening: all 15 review findings fixed** (latency sampling and R-4 masking done;
A1–A5, B1–B2, C1–C3 closed with tests, §6). **Release pre-flight done 2026-12-24:** version
`0.1.0`, CHANGELOG heading prepared, fresh-clone `pip install -e ".[dev]"` + demo + 294 tests
green on Python 3.10 (fastmcp 3.4.17 / mcp 1.30.0; `pytest<9.2` pinned because 9.2.0 crashes
at session start on 3.10), secrets-in-history scan found only fake lab fixtures
(`AKIAIOSFODNN7EXAMPLE`, fake JWT), screenshots/GIF added; **owner's fresh-clone run
completed Dec 24** (version 0.1.0, demo passed, 294 tests passed, fresh venv with
pytest 9.1.1 / fastmcp 3.4.17 / mcp 1.30.0). **M9 shipped 2026-12-24 with the owner's
explicit approval:** pushed to `origin/main` (`39f16f6`), annotated tag `v0.1.0` pushed,
repo made public (owner completed GitHub sudo email verification), GitHub Actions CI green
4/4 (ubuntu/windows × Python 3.10/3.12) on `39f16f6`. Still pending as a follow-up:
**owner's `LEARNING.md` entries (own words, Day 8–12)** — deferred by the owner.
Earlier M9 target was January 2027 (re-baselined 2026-12-01 after A1–A3).
Out of scope by decision: HTTP transport, `prompts/`/`resources/` channels (B4, planned),
LLM-as-judge (stretch), cross-server context isolation (v2), and every trace CLI
(`trace show` / `trace replay` / `trace explain` → v0.2; `cli.py` has only `run`).

**Owner decisions 2026-12-01 (supersede the Nov 25 week plan, which slipped):** finish v0.1.0
properly, don't expand it — fix findings, add regression coverage, sync docs, verify real
functionality, complete release checks. (1) Never at the cost of quality: the Dec 1 estimate
after A1–A3 was 17–26 sessions, so the target is **January 2027** and Dec 13 is dropped.
(2) `trace explain` → v0.2;
docs describe only what exists. (3) Blog / Show HN / LinkedIn / mock interview are
post-release career tasks, not release criteria; screenshots/GIFs and release docs ARE.
Still binding from Nov 25: the owner drives the tests, runs the real environment himself
(filesystem server via npx) and must be able to explain the output; pre-flight = fresh-clone
test, secrets-in-history scan, version → 0.1.0, one solo unaided fresh-clone run (all four
done by Dec 24 — the owner ran the fresh clone step by step). **No push, tag, publish or public
repo without the owner's explicit approval**. v0.2 queue: incident report inside the proxy verdict, trace CLI,
LLM-judge eval, HTTP transport. The real-server smoke script now lives at
`benchmarks/real_server_smoke.py` (runs the official filesystem server through the shield with
the mcp SDK client; `python benchmarks/real_server_smoke.py`, exit 0 = all checks passed).

## 8. Vocabulary (use these exact terms)

C2S / S2C · pump · frame · verdict · hit · span · enforce / monitor / passthrough ·
withheld (B1 description) · quarantined (B2 tool) · withheld-malformed / `malformed-frame`
(C2) · batch / pending batch / local reply / `batch-reply` / `batch-incomplete` (C1) ·
at-rest masking (`--mask-secrets`) ·
rules-v1 · A2/A3a/A4/B1/B2/F1/G1 (taxonomy ids) · E1–E15 / M1–M8 / C1–C9 (benchmark ids) ·
R-1..R-8 (residual risks) · M1..M9 (milestones) · ADR-001.
