# Changelog

All notable changes to AgentShield are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/); versioning: SemVer.

## [Unreleased] — targeting v0.1.0 (January 2027; re-baselined 2026-12-01 after A1–A3)

Everything below is the pre-tag development log, organized by milestone.
The benchmark numbers quoted are reproducible via `python benchmarks/run_bench.py`.

### Added — M1: invisible proxy
- `agentshield run -- <server cmd>`: stdio MCP proxy — the agent talks to us,
  the real server is our child; three thread pumps (C2S / S2C / stderr)
- JSONL session trace, line-flushed, thread-safe; malformed frames recorded,
  never crash (ADR-001 bytes policy)
- Subprocess lifecycle hardening: stdin-EOF polite stop → 3 s grace → kill;
  crash exit-code propagation; Windows + POSIX

### Added — M2: detection (rules-v1)
- 12-regex rule table with severity model (high → BLOCK; 2 distinct mediums →
  BLOCK; 1 medium → REDACT; low never decides)
- `monitor` mode: verdicts recorded, traffic untouched
- Invisible-text defense: Unicode tag-char (U+E0000) ASCII-smuggling decoder
  (decoded text rescanned, hits prefixed `smuggled:`); `invisible-unicode`,
  `homoglyph-mix`, `ansi-escape` rules
- Adversarial caps: 100 k scan chars, 20 hits/rule, collapsed snippets ≤120

### Added — M3: policy + redaction + enforce
- `enforce` mode: BLOCK → protocol-correct synthetic tool error (payload
  never reaches the agent); REDACT → `[REDACTED]` span masking
- `policy.yaml` (v1 schema): tool allow/deny lists + argument regex rules,
  request-side BLOCK; strict validation — invalid policy refuses startup
- Secret redaction in transit: AWS / GitHub / JWT / Bearer patterns; secrets
  never decide the verdict action; `structuredContent` mirror rewritten or
  dropped (fail-closed against re-leak; superseded Dec 2 by review B1 —
  structuredContent is now scanned and masked like every other string)

### Added — M4: demo
- `demo/run_demo.py`: 3 scripted scenarios (enforce block+redact, monitor,
  latency) + metrics table + `metrics.json`

### Added — M5: benchmark + metadata-integrity defenses
- A4: base64/hex encoded-payload decoder — blobs decoded and rescanned
  (`decoded:` hits); JWT segments and binary decodes discarded
- B1: `tools/list` descriptions scanned with the same engine; enforce
  withholds poisoned descriptions, masks secrets, per-tool verdict detail
- B2: rug-pull defense — per-tool fingerprints (description + schemas);
  mid-session redefinition → description withheld + tool quarantined
  (calls denied request-side for the session); `tools/list_changed` flagged
- All 7 malicious lab servers built; `benchmarks/run_bench.py`: 22 golden
  cases → **9/9 attacks caught, 0/7 false positives, ~1–2 ms overhead**
  (M8: latency sampling hardened — interleaved A/B cycles, min of medians,
  after sequential runs could read a spuriously negative overhead)

### Added — M6: packaging + CI
- `pyproject.toml`: `pip install -e .`, `agentshield` console script, MIT license
- GitHub Actions: ruff + mypy + pytest on ubuntu/windows × Python 3.10/3.12
- Manual CI trigger (`workflow_dispatch`)

### Added — M7: documentation
- `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `SECURITY.md`, README v2
  (install path, Claude Desktop drop-in config, honest limitations)

### Added — M8: hardening
- `--mask-secrets`: opt-in at-rest masking of secret patterns across the trace
  (raw frames, forwarded rewrites, redaction-verdict snippets) including a
  fragment tier for tokens truncated by snippet limits; session marked
  `mask_secrets: true`; default stays verbatim (ADR-001) — closes R-4 as an
  operator choice
- Latency methodology: interleaved A/B cycles + min-of-medians (sequential
  direct→shielded runs let the second arm ride warm caches and could read a
  spurious negative overhead); ROUNDS 7 → 15
- `AGENTS.md` (repo root): agent briefing — architecture essentials, the
  never-break invariants, labs→benchmark map, known issues/doc drift, and the
  owner working contract (understand → review → change one thing → explain
  back); auto-loaded by AI coding agents as a context file
- External code review of 2026-11-27 preserved (`docs/REVIEW-2026-11-27.md` +
  `benchmarks/review_repro_2026_11_27.py`): 15 findings — A1–A5 hang/DoS,
  B1–B2 scanner coverage gaps, C1–C3 unscanned frame types; all 15 reproduced
  on the real repo Dec 1. Fixed one per session, failing test first
- Owner decisions Dec 1: Dec 13 aspirational → re-baselined the same day after A1–A3
  to January 2027 (17–26 sessions at the measured pace);
  the trace CLI (`show` / `replay` / `explain`) moves to v0.2 — docs describe
  only what exists; blog / publishing / mock interview are post-release tasks.
  README + `PROJECT_SUMMARY.md` now state the benchmark's scope (payloads in
  `content[].text` / tool `description` only). Dec 2: the proxy now scans every
  string of a result (review B1, below) but no lab puts its payload there yet —
  the README scope note says so until the golden cases exist (next session)

### Fixed
- proxy: the server→agent pump now ends in `finally: _shutdown()` (review A1,
  `docs/REVIEW-2026-11-27.md`) — if that pump dies on an unexpected exception
  (e.g. an unhashable response id, A2), the session now ENDS: the child gets
  stdin EOF, `session_end` is written, the proxy exits with the child's code.
  Before, the main thread waited on a live child forever while the agent waited
  for a response (hang). Regression test
  `test_s2c_pump_failure_ends_the_session_instead_of_hanging` (real `Proxy`
  object, real child, injected failure). Known gap, still open: the frame that
  trips the pump is processed before it is recorded, so it is missing from the
  trace
- proxy: id correlation never uses the raw JSON-RPC id (review A2) — `_id_key()`
  derives a hashable key (str → str; numbers keep `1 == 1.0`; bool excluded;
  list/dict/anything else → canonical JSON text) for every `_pending_calls` /
  `_pending_listings` lookup. Before, a server reply with `"id": []` raised
  `TypeError: unhashable type` inside `_process_response` (killing the pump), a
  request with a list id did the same in `_note_tool_call`, and `"id": true` was
  matched to pending call `1` (`True == 1`) and consumed it. Now a non-conformant
  id is simply "not pending": forwarded + traced, and a call carrying one is
  still tracked and scanned. Tests: `tests/test_proxy_malformed_e2e.py`
  (in-process ×3; e2e: bad-id frame then the valid response — the response
  reaches the agent); repro helpers now track through the real `_note_tool_call`
- proxy: `_inspect_request` computes `is_quarantined = isinstance(tool, str) and
  tool in self._quarantined_tools` once and reuses it in all three places (review
  A3). Before, two later `tool in self._quarantined_tools` lookups sat outside the
  string guard, so a `tools/call` with a list/dict `name` raised `TypeError` — but
  only under three conditions together: enforce mode, a tool already quarantined
  (B2), and an argument-rule BLOCK (which is what carried execution to those lines).
  Now such a call is simply "not the quarantined tool": blocked by the arg rule
  with the normal `blocked-request` label, and the session survives. Tests:
  `tests/test_proxy_malformed_e2e.py` (in-process ×3, a string-name guard for the
  `quarantined` label, and e2e with a real B2 quarantine followed by the malformed
  call and a healthy follow-up call)
- proxy: every string VALUE of a tools/call response is scanned (review B1,
  `docs/REVIEW-2026-11-27.md` B1a–d; owner decisions D1–D5, Dec 2). Before,
  only `content[].text` was joined into the scanner's buffer, so the very
  same payload passed untouched — and untraced as a verdict — in
  `structuredContent`, an embedded `resource.text`, a `resource_link`
  (name/title/description), and in JSON-RPC `error.message` / `error.data`
  (an error frame has no result at all). Now `_payload_leaves` walks `result`
  (or `error`) in document order and joins every distinct string with `\n`
  into ONE buffer: same `scan()`, same caps, same three passes. Decisions,
  each pinned in `tests/test_proxy_result_fields.py`:
  - **D1** values only — JSON keys are NOT scanned (a payload that is only a
    key passes: residual R-7); the envelope (`jsonrpc`/`id`/`method`) is
    excluded by starting the walk at `result`/`error`. An identical string
    is scanned ONCE however many fields it sits in, and every occurrence is
    still masked. Keys still name fields in a hit's `where`: plain
    identifiers by name, anything else by position — an address never
    echoes a hostile key.
  - **D2** a `structuredContent` is never dropped: its strings are scanned,
    so it is masked in place like everything else (reverses the M3
    fail-closed stopgap; strict clients require it). Removed: `_result_text`,
    `apply_redactions`; one masking primitive remains, `redaction.mask_spans`.
  - **D3** the scan budget fails closed: a tools/call result (or error frame)
    whose strings exceed the 100 k-char cap is never an ALLOW — it gets a HIGH
    `scan-budget-exceeded` finding, so monitor records BLOCK explicitly and
    forwards, and enforce withholds the frame with a message that says why.
    Documented cost: a merely huge clean result is withheld in enforce mode
    too (accepted). A tool DESCRIPTION over the budget stays flag-only —
    deferred to B2 by the owner; request-side arguments: deferred.
  - **D4** `where` (the field path) appears only on hits found OUTSIDE
    `content[].text`; content hits keep the original five-key shape, so
    existing traces read as before. A string that sits in several places (the
    fastmcp mirror: `content[].text` + `structuredContent`) adds `also_in` =
    the other addresses (capped at 20 + `+N more`) — de-duplication saves
    work, it never hides a location from the record (owner check, pinned).
  - **D5** error frames use the same model: BLOCK → a synthetic JSON-RPC
    error (code -32603, same `id`, payload and `data` withheld — an error
    stays an error); REDACT → masked in place, `code` and safe `data` kept.
  One exclusion, by part TYPE and never by field name: `image`/`audio`
  parts' `data` (schema base64 bytes the agent renders, never reads —
  would only burn the scan budget). The walk is iterative (no RecursionError
  on hostile depth) and `type` is string-checked before the set lookup (an
  unhashable `type` must not crash the pump — the A2/A3 lesson).
  Tests: `tests/test_proxy_result_fields.py` (28: B1a–d BLOCK, error-frame
  shape, REDACT/secrets masked in place per field, keys-excluded,
  scan-once/mask-everywhere + every location audited (`also_in`, capped),
  `where` rule, budget fail-closed in enforce +
  explicit in monitor, image exclusion, hostile depth, monitor
  byte-identity, clean control, e2e over the real proxy) and
  `tests/test_redaction.py` (`mask_spans`). Review repro: B1a–d now "not
  reproduced" (7 of 15 remain: B2, C1–C3). Golden cases for the other
  fields are the NEXT session — the benchmark number still covers
  `content[].text` / `description` payloads only.
- detection: `exfil-verb-to-url` false positive — the rule fired on the verb
  ALONE, so ordinary tool text ("Copy this link to invite your team: https://…",
  "Upload your CSV to https://…", "Export … https://…") was BLOCKed at high
  severity; the lab clean tools never exercise that phrasing, so the
  benchmark's 0 FP could not see it. The rule now requires a sensitive object
  between verb and URL (contents/file/credentials/tokens/secrets/passwords/
  keys/dump, or a pasted secret value); "leak" dropped (noun use in news
  text); pinned from both sides in tests (5 benign ALLOW, 4 attack BLOCK)
- docs synced to M8 reality: README test count; `PROJECT_SUMMARY.md` status,
  resume labels and progress table; labs/01 README lab names; `ATTACK_TAXONOMY`
  §2 header / G2 / §10 scoreboard; ROADMAP M1 marker
- docs: "replay any session" → "audit any session" — traces are recorded, a
  `trace replay` CLI is still planned, not built
- packaging: `pip install -e .` failed outright on stock Python 3.10 — the
  bundled pip 21.2.3 predates PEP 660 (pyproject-only editable installs:
  "setup.py or setup.cfg not found"); CI never saw it (Actions ships modern
  pip). Found via a fresh-clone stranger test; README quickstart now creates
  a venv and upgrades pip first
- POSIX exit-code propagation: signal deaths (-9) wrapped to 247 at the OS
  boundary, desyncing `session_end.exit_code` from the proxy's real status;
  normalized once after `wait()` (Windows unaffected)
- REDACT enforcement path crash (missing import) that deadlocked the S2C pump
- Trace hygiene: flagged tools appeared twice in `tools/list`
  `verdict.tools` (stray append after both creation paths); regression-pinned

[Unreleased]: https://github.com/Kowsalyajikkigari/AgentShield_/compare/HEAD
