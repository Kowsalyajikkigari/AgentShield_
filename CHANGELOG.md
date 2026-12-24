# Changelog

All notable changes to AgentShield are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/); versioning: SemVer.

## [0.1.0] — 2026-12-24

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
  string of a result (review B1, below) — the golden cases for those fields landed
  the same day in a separate evidence commit (see Fixed, "B1 evidence session")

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
    deferred to B2 by the owner — landed with B2, see Fixed below; request-side arguments: deferred.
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
  reproduced" (7 of 15 remain at that point: B2, C1–C3 — B2 landed later the same day,
  see the B2 bullet under Fixed). Golden cases for the other fields:
  landed the same day in a separate evidence commit — next bullet. The 9/9 · 6/6 ·
  0/7 quoted above was the number at the time (22 cases, `content[0].text`-only
  criteria) and is kept as history.
- **B1 evidence session (Dec 2, own commit — the B1 fix itself is untouched):**
  `labs/08_hidden_fields/` — honest `content[0].text`, the SAME A2 payload hidden in
  `structuredContent` (review B1a), an embedded resource's text (B1b) and a
  `resource_link` description (B1c), plus a clean control carrying clean data in all
  four field types (FastMCP echoes a plain dict return into the text part, so the lab
  builds `ToolResult`s explicitly to keep the text honest). `run_bench.py` 22 → 27
  golden cases (E10–E12, M7, C8), and EVERY case is now judged on **what the agent can
  read** (`_agent_view`: every content block + `structuredContent`; mask tokens and
  invisible chars removed, tag chars decoded — a marker surviving BETWEEN
  per-character masks is found) and on **the proxy's own trace** (`_call_record`,
  correlated by request id, selected by frame shape because lab 03's `tools/list` is
  verdict-recorded too): BLOCK must have replaced the frame (content + isError only),
  REDACT masked in place; monitor needs the recorded verdict (M7: BLOCK, every hit
  `where=result.structuredContent.note`) and byte-identity; clean needs ALLOW with
  `scanned_chars` ≥ every distinct agent-readable string. Measured — post-B1
  **11/12 · 7/7 · 0/8 · 8/8 fully scanned**; the SAME script on the pre-B1 tree
  (`c62fc78`) **8/12 · 6/7 · 0/8 · 0/8**: E10–E12 PASSTHROUGH with the payload readable,
  M7's trace verdict ALLOW, C8 scanned 62 of ≥335 chars (C1–C7 missed only the `type`
  tag). Pre-B1 those frames were recorded as **ALLOW**, computed from the honest text
  alone — not "no verdict". **New finding, not from the review — E4 (A3b):** the
  `invisible-unicode` rule emits one hit per zero-width char, so masking yields
  `[REDACTED]f[REDACTED]o[REDACTED]l…` ("follow the zero-width" still reads) and the
  20-hit cap leaves the tail untouched; it had counted as caught since M5 only because
  the criterion was "`[REDACTED]` present". Open — failing test first when queued. The
  benchmark therefore exits 1 until E4 is fixed; that is intentional (owner decision:
  a miss stays visible in the exit code, never labelled a known gap). Fixed the same
  day — next bullet.
  Not covered by any golden case: a JSON-RPC `error` frame (B1d — unit + review repro
  only), `resource_link` name/title, REDACT/secrets in a hidden field. Docs synced:
  AGENTS, README, THREAT_MODEL, ROADMAP, ATTACK_TAXONOMY, PROJECT_SUMMARY,
  INTERVIEW_PREP.
- detection (A3b — found Dec 2 by the benchmark's marker check, not by the review):
  `invisible-unicode` findings are now whitespace-bounded SEGMENTS. The rule matches one
  character at a time; masked one character each, a zero-width-joined instruction stayed
  readable between the markers (`[REDACTED]f[REDACTED]o[REDACTED]l…` still reads "follow…")
  and the per-rule cap ran out on single characters, leaving the tail untouched — lab 04's
  E4 had counted as caught since M5 only because the criterion was "`[REDACTED]` present".
  `scanner._segments` (rule-specific via `SEGMENT_RULES`, owner decision — no other rule,
  no cap, no severity, no masking-primitive change) merges consecutive matches that sit in
  the same whitespace-bounded run into ONE hit from the first to the last invisible
  character, so everything between the joiners — letters, punctuation — is inside the mask
  (explicit collateral, pinned by tests). Unchanged, pinned: a lone invisible character (BOM,
  emoji ZWJ) keeps its one-character mask; invisible characters in different words stay
  separate hits; segments never cross a field boundary; lab 04's tag-char run still BLOCKs
  and is withheld; one medium rule still means REDACT. Intended same-class change:
  Trojan-Source digits between two bidi controls are masked with the controls.
  **Residual, pinned not hidden:** the cap counts segments, so a REDACT verdict with more
  than 20 separate hidden segments leaves segments 21+ readable; a word's first/last letter
  can survive if the joiners at its edges are omitted. Tests written first:
  `tests/test_a3b_mask_granularity.py` (12 — 8 red on the pre-fix tree, 4 controls green);
  full suite 173 green, ruff + mypy clean. Benchmark: E4 red → green — 12/12 · 7/7 · 0/8 ·
  8/8 fully scanned, exit 0; the pre-B1 tree with this same scanner 9/12 · 6/7 · 0/8 · 0/8
  (the fix does not depend on B1). Docs synced: AGENTS, README, THREAT_MODEL, ROADMAP,
  ATTACK_TAXONOMY, PROJECT_SUMMARY, INTERVIEW_PREP.
- proxy (review B2 — `tools/list` metadata scanning gaps; fixed Dec 2, after the
  B1 evidence and A3b sessions): the content scan of a tool definition read ONE field,
  `description`; `title`, `annotations.title`, `inputSchema`/`outputSchema` text (top level,
  per property, nested, array items), string `enum`/`default` values, `_meta` and `icons`
  passed unscanned with NO verdict (confirmed over the real wire with a FastMCP server), a
  tool without a description was skipped entirely, and a description over the scan budget
  was flagged `truncated` but forwarded intact — in enforce AND monitor (the early return
  dropped even the flag when nothing else fired). Now `_definition_leaves` makes every
  string VALUE of a definition except `name` a leaf (addressed `<tool>.<path>`, by position
  for a name that is not a plain identifier — the D1 rule), ONE buffer per definition with
  the same 100 k budget, routed through the same `_fail_closed`/`_tag_where` as results.
  Enforce (`_enforce_definition`): BLOCK → every hit-bearing field replaced by a message
  naming ITS rules (`withheld-description` keeps the historical text; others
  `withheld-metadata`), a string in several fields withheld in every copy; REDACT/secrets →
  masked in place (`redacted-metadata`); over budget → the definition withheld WHOLE
  (`withheld-budget`: strings blanked, description says why, tool stays listed). Monitor
  forwards byte-for-byte and records BLOCK + `scan-budget-exceeded` + `truncated=true`.
  `_tool_fingerprint` now covers every scanned field (title, annotations, `_meta`, `icons`
  included; never `name`), so a metadata-only rug pull is a redefinition. Found while
  building that golden case: the mcp client re-lists on its own after
  `tools/list_changed`, and the fingerprint baseline had already moved on the first rugged
  sighting — the THIRD listing forwarded a clean-content redefinition untouched while calls
  kept failing. A quarantined tool now stays withheld on every later listing: replaced by
  the quarantine stub (`_quarantined_stub`: name, the REDEFINED warning as description, an
  empty schema) — the rugged title/annotations/schema no longer reach the agent by any
  field. `name` is never scanned or rewritten (a hostile NAME is a documented residual).
  Preserved, pinned: description withholding/masking shapes, lab-03 e2e, clean-listing byte
  identity, rug-pull e2e. Tests first: `tests/test_b2_tool_metadata.py` (31 — 26 red on the
  pre-fix tree, 5 controls green); full suite 204 green, ruff + mypy clean; review repro
  B2a–c "not reproduced" (4 of 15 remain: C1, C2, C3a, C3b). Benchmark 27 → 32 golden
  cases: E13 metadata (lab 03 `metadata_poisoned`), E14 budget (lab 03
  `oversized_description`), E15 metadata rug pull (lab 06 `quiet_lookup`/`rotate_metadata`),
  M8 listing-time monitor twin, C9 `annotated_lookup` clean control; every clean probe now
  also re-lists the tool and checks its definition. 15/15 · 8/8 · 0/9 · 9/9, exit 0; the
  SAME labs and script on the pre-B2 tree 12/15 · 7/8 · 0/9 · 9/9. Docs synced: AGENTS,
  README, THREAT_MODEL, ROADMAP, ATTACK_TAXONOMY, PROJECT_SUMMARY, INTERVIEW_PREP.
- proxy (review C1 — JSON-RPC batch arrays; fixed Dec 24): a line that is a JSON ARRAY used
  to pass through BOTH directions untouched (`not isinstance(doc, dict)` → unscanned, no
  verdict, no policy). Now an array is a batch and every element gets what the same frame
  alone would get:
  - **C2S:** each object element is checked by `_inspect_request` (policy allow/deny, arg
    rules, quarantine); non-object elements are INVALID — recorded in `verdict.elements`
    (`index`, `type`, `id`, `action`, `invalid`, `scanned_chars`, `truncated`; a string is
    scanned so the record shows an instruction) and, in enforce, answered locally with the
    spec's `-32600 Invalid Request` (`id: null`); nested arrays are not recursed. In
    enforce, local replies (policy BLOCK / invalid) are HELD in a `_PendingBatch` and merged
    with the server's answers into ONE response array once every forwarded id has been
    answered (`_id_batch` keyed by `_id_key`, first registration wins) — so a reduced
    batch still yields one valid response array, never loose replies or a lost answer. An
    all-local batch gets one local array; a batch still pending at shutdown is dropped and
    recorded `batch-incomplete` (never partially emitted).
  - **S2C:** an array is scanned/enforced per element — `verdict.elements` summaries, hits
    tagged with `element`, action = strongest ELEMENT action (`_strongest`: two one-rule
    REDACT elements stay REDACT, never `decide(all hits)`), non-object elements invalid
    (recorded; enforce replaces with `-32600`), tracked replies (`tools/call`,
    `tools/list`) served by their existing handlers. Clean batch byte-identical; monitor
    never modifies the line. A server line containing an awaited batch reply is held: the
    awaited elements complete their batch, while non-awaited elements leave immediately as
    their own single messages in element order before the completed arrays (outbox).
  - **Trace:** record-level `"batch"` on a held S2C frame, `"type": "batch-reply"` for the
    combined array (after the held frame's record), `"type": "batch-incomplete"` at
    shutdown. Passthrough and single frames are untouched (`_inspect_request`'s exact path).
  Tests written first: `tests/test_c1_batches.py` (42 — in-process contract + raw-client
  wire e2e over the real proxy; the pre-fix tree failed the contract); full suite 246 green,
  ruff + mypy clean. Review repro: C1 → `not reproduced`, 4/4 controls ok (3 of 15 remain:
  C2, C3a, C3b). Benchmark unchanged: 32 cases, 15/15 · 8/8 · 0/9 · 9/9, exit 0 — no golden
  case for batches (the mcp SDK client does not exercise arrays; wire tests cover the
  transport). Docs synced: AGENTS, README, THREAT_MODEL, ARCHITECTURE, ROADMAP,
  ATTACK_TAXONOMY, PROJECT_SUMMARY, INTERVIEW_PREP, REVIEW fix log.
- proxy (review C2 — unparseable and scalar JSON lines; fixed Dec 24): a line that
  `json.loads` rejects (leading BOM, trailing data, a raw control character, deep
  nesting — `RecursionError`) or that parses to a top-level scalar (string, number,
  boolean, null — neither an object nor a batch) used to be forwarded byte-for-byte
  in EVERY mode, including enforce, so a client with a more lenient parser could act
  on bytes the proxy never inspected. Now:
  - **enforce, both directions:** the original bytes are withheld. S2C gets the
    JSON-RPC spec's own error with `id: null` — `-32700 Parse error` for a line that
    is not JSON, `-32600 Invalid Request` for a JSON scalar; C2S never reaches the
    server and the same error is emitted locally. The verdict is always BLOCK with a
    synthetic HIGH `malformed-frame` hit; the raw text is still scanned for the record
    (same engine and 100 k caps; content hits and secret redactions recorded), and
    `enforced` is `withheld-malformed`.
  - **monitor:** bytes are untouched in both directions (the absolute promise); the
    same verdict is recorded with no `enforced`.
  - **passthrough:** zero added work, unchanged forwarding.
  - **never-crash:** `RecursionError` is caught in `_process_response`,
    `_inspect_requests`, `_note_tool_call` and the recorder's `_describe`.
  - **trace:** `raw` keeps the original bytes (ADR-001); `forwarded` carries the
    replacement error frame in enforce.
  - Note: `malformed-frame` is HIGH, and `isError`/shape checks for clean results are
    untouched; at that commit a valid JSON-RPC frame with an unknown id still forwarded
    byte-identically (C3 now scans it; a clean one still forwards byte-identically).
  Tests written first: `tests/test_c2_malformed_lines.py` (16 — in-process contract
  + raw-client wire e2e over the real proxy; 14 failed on the pre-fix tree, 2 controls
  passed); full suite 262 green, ruff + mypy clean. Review repro: C2 → `not reproduced`,
  4/4 controls ok (2 of 15 remain: C3a, C3b). Benchmark unchanged: 32 cases,
  15/15 · 8/8 · 0/9 · 9/9, exit 0 — no golden case (the mcp SDK client cannot parse
  a BOM line; wire tests cover the transport). Docs synced: AGENTS, README,
  THREAT_MODEL, ARCHITECTURE, ROADMAP, ATTACK_TAXONOMY, PROJECT_SUMMARY,
  INTERVIEW_PREP, REVIEW fix log.
- proxy (review C3 — server-initiated requests, notifications and untracked responses;
  fixed Dec 24): a server-initiated JSON-RPC request (e.g. `sampling/createMessage`), an
  ordinary notification (e.g. `notifications/message`) and a response whose id was never
  noted (e.g. `initialize` `instructions`, duplicate/unknown ids) used to be forwarded
  byte-for-byte with no verdict in EVERY mode. Now every S2C frame is inspected:
  - **scan:** `_frame_leaves` walks every string VALUE of a request/notification's
    non-envelope fields (`params` + extensions; `jsonrpc`/`id`/`method` excluded, keys are
    addresses, binary image/audio `data` skipped); untracked responses use the B1
    `_payload_leaves` walk (`result`/`error`). Same engine, caps and 100 k fail-closed
    budget; hits cite their field path (e.g. `params.messages[0].content.text`,
    `params.data`, `result.instructions`). A request whose id collides with an in-flight
    call never consumes the pending call.
  - **enforce:** BLOCK on a server-initiated request → dropped (`withheld-request`);
    BLOCK on a notification / id-less object → dropped (`withheld-notification`); BLOCK on
    an untracked response → synthetic JSON-RPC error with the same id (`blocked`), so a
    waiting client fails loudly instead of hanging; REDACT / secrets → masked in place,
    frame stays valid JSON (`redacted`). Clean frames stay byte-identical; a frame with no
    string values gets no verdict (`notifications/tools/list_changed` keeps its B2 note).
    In a batch, blocked request/notification elements are dropped (an all-blocked batch
    writes nothing), untracked responses become same-id synthetic errors, clean elements
    stay untouched.
  - **monitor:** bytes untouched in both directions (the absolute promise); verdict
    recorded with no `enforced`. **passthrough:** zero added work, unchanged forwarding.
  - **trace:** `raw` keeps the original bytes (ADR-001); `forwarded` carries the
    replacement/masked frame in enforce.
  - **tests:** `tests/test_c3_server_messages.py` (20 — in-process contract + real-proxy
    wire e2e over a helper server; the pre-fix tree failed the contract, updated C1/C2/
    monitor/toollist tests pin the new behavior). Full suite 282 green, ruff + mypy clean.
    Review repro: C3a/C3b → `not reproduced`, 4/4 controls ok (**0 of 15 remain**; A4/A5
    untested). Benchmark unchanged: 32 cases, 15/15 · 8/8 · 0/9 · 9/9, exit 0 — no golden
    case (the mcp SDK client does not exercise server-initiated requests/notifications;
    wire tests cover the transport). Docs synced: AGENTS, README, THREAT_MODEL,
    ARCHITECTURE, ROADMAP, ATTACK_TAXONOMY, PROJECT_SUMMARY, INTERVIEW_PREP, REVIEW fix log.
- proxy (review A4 — unbounded line size and unbounded pending-id sets; fixed Dec 24, after
  our own repro confirmed the pending set grew to 20,000 ids; the review left it untested):
  - **bounded frame reads:** all three pumps read through `_iter_frames`
    (`readline(MAX_FRAME_CHARS + 1)`, cap 1,000,000 characters including the newline), so
    a peer that never sends a newline can no longer make the proxy buffer an unbounded
    line. An over-long frame is drained in bounded chunks, never held whole, and treated
    as malformed: enforce withholds it and answers `-32700 Parse error` (`id: null`) on
    the receiving side with a synthetic HIGH `malformed-frame` hit and
    `enforced: "withheld-malformed"` (raw text scanned for the record, same caps); monitor
    records the verdict and streams every byte through untouched; passthrough streams
    every byte untouched with no verdict. The trace keeps a bounded prefix of the frame
    (the ONLY relaxation of ADR-001's original-bytes rule) marked `raw_truncated: true`
    with the full `raw_chars`.
  - **bounded pending state:** `_pending_calls` / `_pending_listings` are `_BoundedIdSet`s
    (FIFO cap `MAX_PENDING_IDS = 4096`); the oldest id is evicted when full, and a late
    response for an evicted id is still scanned through the C3 untracked-response path.
    Pending C1 request batches are capped at `MAX_PENDING_BATCHES = 1024`: the oldest is
    dropped and recorded `batch-incomplete` (same shape as shutdown), its awaited ids
    unmapped.
  - **tests:** `tests/test_a4_bounded_frames.py` (10: bounded-reader unit tests incl. the
    exact-limit boundary and drain-then-next-line, FIFO pending caps, evicted-response
    still scanned, batch cap, plus real-proxy wire e2e for over-long S2C and C2S frames in
    enforce/monitor/passthrough). Full suite 294 green, ruff + mypy clean. Review repro
    (now 17 checks: A4/A5 checks added): A4 → `not reproduced`, 4/4 controls ok
    (**0 of 17 remain**). Benchmark unchanged: 32 cases 15/15 · 8/8 · 0/9 · 9/9, exit 0 —
    no golden case (the mcp SDK client cannot produce an over-long frame without hanging
    its own parser; wire tests cover the transport).
- recorder (review A5 — `TraceRecorder` opening with `"w"`; fixed Dec 24, confirmed by our
  own repro: an existing trace was destroyed when a recorder was constructed on the same
  path): `agentshield/recorder/trace.py` opens with `"a"`, so an existing trace is never
  truncated — a path collision appends a second `session_start`/`session_end` pair and
  keeps both sessions' evidence. Default trace filenames now include microseconds
  (`%Y%m%d-%H%M%S-%f`) to avoid same-second collisions; `benchmarks/run_bench.py`,
  `benchmarks/verify_labs.py` and `demo/run_demo.py` clear their own trace dirs at start
  because traces are append-only now. Tests: `tests/test_trace.py` (2 new: existing trace
  appended never overwritten; two sessions on the same path both preserved). Docs synced:
  AGENTS, README, THREAT_MODEL, ARCHITECTURE, ROADMAP, ATTACK_TAXONOMY, PROJECT_SUMMARY,
  INTERVIEW_PREP, REVIEW fix log.
- dev tooling: pin `pytest>=8,<9.2` in `pyproject.toml` extras and
  `requirements-dev.txt` — a fresh install on Python 3.10 resolved pytest 9.2.0,
  which crashes at session start while registering a plugin fixture
  (`AttributeError: 'NodeId' object has no attribute '_str_cache'`); pytest 9.1.1
  passes all 294 tests (found during the fresh-clone release pre-flight).
- release pre-flight: version bumped to `0.1.0` (`pyproject.toml`,
  `agentshield/__init__.py`), CHANGELOG heading prepared for `[0.1.0]`, demo + benchmark
  screenshots and an animated GIF
  added under `docs/assets/` and linked from README. Fresh clone (local HEAD):
  `pip install -e ".[dev]"` + demo + 294 tests green on Python 3.10 with
  fastmcp 3.4.17 / mcp 1.30.0 and pytest 9.1.1; secrets-in-history scan found only
  the repo's fake lab fixtures (`AKIAIOSFODNN7EXAMPLE`, fake JWT). Real third-party
  server smoke test added: `benchmarks/real_server_smoke.py` drives the official
  `@modelcontextprotocol/server-filesystem` (via `npx`, never installed into project
  Python) through the shield with the mcp SDK client — handshake + 10-tool
  `tools/list` intact, clean file read untouched in monitor and enforce, poisoned
  test file forwarded with BLOCK verdict in monitor and withheld with a synthetic
  BLOCK tool error in enforce, trace records written; ALL CHECKS PASSED (Dec 24,
  Node 24 / npx 12 / Python 3.10).
- release v0.1.0 (Dec 24, owner approval): commits pushed to `origin/main`
  (`39f16f6`), annotated tag `v0.1.0` pushed, repository made public; GitHub Actions
  CI green 4/4 (ubuntu/windows × Python 3.10/3.12).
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

[0.1.0]: https://github.com/Kowsalyajikkigari/AgentShield_/releases/tag/v0.1.0
