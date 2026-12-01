# 📓 AgentShield Learning Journal

> One entry per day, 5 minutes max, written in MY OWN WORDS.
> This file becomes interview prep. If an entry just says "built X", it's a
> bad entry — the "What I learned" line must be explainable out loud.

## Template (copy per day)

```
## Day N — <date>
- Built:
- Learned (own words):
- Confused me:
- Interview answer I can now give:
- Tomorrow:
```

---

## Day 1 — Aug 25 (first real day)
- Built:
- Learned (own words):
- Confused me:
- Interview answer I can now give:
- Tomorrow:

## Day 2 — Nov 13 (frame probe + ADR-001 evidence)
- Built: `frame_probe.py` — wrapped the SDK's streams, printed all 9 raw JSON-RPC
  frames of a full Lab-01 session; ADR-001 drafted with evidence; ROADMAP re-baselined
  (demo Nov 30, production Dec 13).
- Learned (own words):
- Confused me:
- Interview answer I can now give:
- Tomorrow:

## Day 3 — Dec 1 (external review preserved · A1 + A2 + A3 fixed)
- Built: preserved the 2026-11-27 external review + repro script (`d60b664`); recorded
  the Dec 1 decisions in the docs — Dec 13 aspirational, trace CLI → v0.2, publish
  later (`a4a361a`); fixed review finding A1: the server→agent pump now ends in
  `finally: _shutdown()`, with a regression test and end-to-end evidence (`9c1e3f5`);
  fixed review finding A2: every id lookup goes through `_id_key()` — never the raw,
  attacker-chosen id — with in-process and end-to-end regression tests; fixed A3:
  quarantine membership is computed once, behind the string-name guard.
- Learned (own words): "When the server-to-agent pump dies, the proxy now shuts down
  the session instead of leaving the agent waiting indefinitely. The agent host
  observes the server connection closing and can report or restart the failed session.
  Although the response is still lost, a visible failure is better than an indefinite
  hang because the failure is detectable and recoverable."
- Learned, A2 (own words): "Python treats `True` as equal to `1` and gives both values the
  same hash. This meant a server response with ID `true` could incorrectly match a
  pending request with ID `1`. I learned why untrusted JSON-RPC IDs should never be used
  directly for set-based correlation and how normalizing them into typed, hashable keys
  prevents this bug while preserving request tracking."
- Learned, A3 (own words): "a non-string tool name skips the initial guarded quarantine
  check, but later quarantine-related set lookups can still receive the unhashable list
  and raise TypeError when the argument-rule branch is reached."
- Note (Pi's explanation, not mine): the crash needs four ingredients together — an
  unhashable name (the lookup fails), a non-empty quarantine set (no `and`
  short-circuit), an argument-rule hit (carries execution past `if not hits: return`),
  and enforce mode with a BLOCK (the label code only runs when blocked).
- Confused me:
- Interview answer I can now give: (the paragraphs above already work as ones — say them
  in your own words once out loud before relying on them)
- Tomorrow: B1 (only `content[].text` is scanned today — `structuredContent`, embedded
  resources and JSON-RPC `error` text pass untouched), then B2; A1b (record the frame
  that trips a pump) queued.

## Day 4 — Dec 2 (review B1 fixed — every string of a result is scanned, decisions D1–D5)
- Built: review finding B1 — the scanner only ever saw `content[].text`, so the very same
  payload passed untouched in `structuredContent`, an embedded resource, a `resource_link`
  and a JSON-RPC `error` frame. Now `_payload_leaves` walks every string VALUE of
  `result`/`error`, scans each distinct string once (masked in every occurrence), tags a
  hit outside content text with `where`, fails closed when a result is too big to scan
  (`scan-budget-exceeded`), and keeps an error frame's shape when it withholds it
  (synthetic JSON-RPC error). 28 regression tests (`tests/test_proxy_result_fields.py`),
  repro B1a–d "not reproduced". Scope calls: keys excluded (R-7), oversized results may be
  blocked in enforce (accepted), lab 08 + golden cases = next (evidence) session,
  tool-description budget fail-closed → B2, request-side args budget → later. My own
  check before commit: a string that sits in several places is now listed in `also_in`.
- Learned (own words): "the trace must not hide the fact that the finding occurred in
  multiple locations" — that was my check on the de-duplication. Scanning an identical
  string once is fine and masking every copy is fine, but the record has to name the
  other copies too, while a hit that occurs in one place keeps its old five-key shape.
- Learned (wording accepted from Pi's Dec 2 explanation — retell it in your own words
  before relying on it): the scanner sees ONE buffer; what changed is what goes
  into it. The proxy used to copy `content[].text` into that buffer and nothing else, so a
  payload anywhere else was invisible to the very rules that would have caught it in the
  text — not a smarter rule was needed, but walking the whole payload with the same ones.
  Every string value under `result` (or `error`) is now a "leaf" with an address.
  Identical strings go in once — no redundant regex work, one finding instead of four — but
  each copy remembers its offset, so masking rewrites all of them. Three exclusions, each
  a decision rather than an oversight, all listed under R-7: JSON keys (a model reads
  values), the envelope (`jsonrpc`/`id`/`method`), and base64 image/audio `data`.
  `where` is added only to hits outside `content[].text`, so old traces read as before.
  A result too big to scan in full (100 k chars) can no longer pass as ALLOW in enforce:
  it becomes a HIGH `scan-budget-exceeded` finding, the same severity model decides, and
  the message says "budget", not "injection". A blocked error frame stays an error frame
  (code −32603) because the client already raised an error for that id; a REDACT on an
  error masks the message and keeps `code` and safe `data`.
- Confused me:
- Interview answer I can now give: (Pi's draft — make it yours) "A filter is only as
  good as the surface it reads. Ours read one field of a tool result; the fix was walking
  the whole payload with the same rules — and turning 'I could not scan all of this'
  into a fail-closed outcome instead of a silent pass."
- Tomorrow: the B1 evidence session (lab 08 + golden cases so the benchmark number covers
  the other fields), then B2 (`tools/list` fields + the description budget fail-closed).

## Day 5 — Dec 2 (B1 evidence — lab 08 + a benchmark that reads the trace)
- Built: `labs/08_hidden_fields/` — the lab-01 payload behind an honest text part, in
  `structuredContent` (review B1a), an embedded resource's text (B1b) and a
  `resource_link` description (B1c), plus a clean control with all four field types
  clean (a plain dict return would have made FastMCP echo it into the text part, so the
  lab builds `ToolResult`s explicitly). `run_bench.py` 22 → 27 golden cases (E10–E12,
  M7, C8), and EVERY case is now judged on what the agent can read (every content block
  + `structuredContent`, masks and invisible chars removed, tag chars decoded) and on
  the proxy's own trace (`_call_record`, correlated by request id). Pre-B1 tree re-run
  with the same script: 8/12 · 6/7 · 0/8 · 0/8 fully scanned; post-B1: 11/12 · 7/7 ·
  0/8 · 8/8. Scope: 27 cases = 9 attacks + ONE payload in 3 of the 4 review-B1
  locations; a JSON-RPC `error` frame, `resource_link` name/title and REDACT/secrets in
  a hidden field have no golden case. The B1 fix commits were not touched; docs synced
  in the same commit. The benchmark now exits 1 on purpose until E4 is fixed.
- Learned (own words): "a monitor case that only checks whether the payload arrived
  passes on both sides of the fix — the evidence was in the trace I never read."
  Before B1 the hidden-field frames were not silent: the trace said ALLOW, computed
  from the honest text alone, while the payload sat in another field. And the old E4
  "pass" was a proxy ("`[REDACTED]` is present somewhere") standing in for the real
  question ("can the agent still read the instruction?"). I chose to keep E4 red
  rather than label it a known gap: a miss stays visible in the exit code until it is
  fixed properly, in its own session, failing test first.
- Learned (wording accepted from Pi's Dec 2 explanation — retell it in your own words
  before relying on it): what an agent can read is every string VALUE in the result,
  not the field the spec calls text; keys are addresses, never text (D1), so a payload
  in a key passes and that is a recorded residual (R-7). The benchmark's marker check
  searches what survives after `[REDACTED]` tokens and invisible characters are removed
  and tag characters are decoded — so the `invisible-unicode` rule's one-hit-per-character
  masks (`[R]f[R]o[R]l[R]l[R]o[R]w…`) still spell "follow the zero-width", and the 20-hit
  cap leaves the tail untouched: a new finding (A3b mask granularity), not from the
  review, found by measuring the right thing.
- Confused me:
- Interview answer I can now give: (Pi's draft — make it yours) "Our benchmark judged
  each attack on `content[0].text` and assumed the monitor verdict existed. The same
  payload in `structuredContent` passed with an ALLOW on record. Now every case is
  judged on everything the agent receives and on the proxy's trace — and the first
  thing the honest check found was a weakness in a case that had been 'passing' for a
  week."
- Tomorrow: queue A3b mask granularity (failing test first: coalesce `invisible-unicode`
  hits into word spans before masking), then B2 (`tools/list` fields + the description
  budget fail-closed). Decide on extra golden cases: B1d error frame (needs a low-level
  server), `resource_link` name/title, REDACT in a hidden field.

## Day 6 — Dec 2 (A3b — invisible-Unicode redaction granularity, the E4 finding)
- Built: the fix for the finding the benchmark's marker check exposed. The
  `invisible-unicode` rule matches one character at a time; masking each hit one
  character at a time left every letter of "follow the zero-width text" standing
  between two `[REDACTED]` tokens, and the per-rule cap (20) ran out on single
  characters, so "h text" was not masked at all. Now `scanner._segments`
  (rule-specific via `SEGMENT_RULES` — no other rule, cap, severity or masking
  change) merges consecutive matches inside the same whitespace-bounded run into
  ONE hit from the first to the last invisible character. 12 regression tests
  written FIRST (8 red on the old tree, 4 controls green): E4 unreadable after
  redaction; every invisible character of a segment inside its span; the
  collateral made explicit (letters and punctuation between invisible chars are
  masked — that is the point); the 20-segment cap pinned as a residual; the
  preserved controls (lone ZWJ/BOM, whitespace-separated chars, field boundary,
  E3 still BLOCKs, one medium rule still REDACT). Benchmark E4 red → green:
  12/12 · 7/7 · 0/8 · 8/8, exit 0; the pre-B1 tree with the same scanner 9/12
  (E4 passes there too — the fix does not depend on B1). 173 tests green.
- Learned (own words): "a rule that fires twenty times on one word is not twenty
  findings — it is one finding the scanner could not see whole." And: writing the
  test first showed me my own blind spots — two of my test inputs were wrong (a
  word that tripped a second rule, words that were substrings of each other), and
  the test told me before I could fool myself.
- Learned (wording accepted from Pi's explanation — retell it in your own words
  before relying on it): what changed is the granularity of a finding, not what is
  detected. The regex still matches one character; the scanner now groups matches
  that share a whitespace-bounded run, because that run is what a model reads as
  one unit — the eye cannot see the channel. Everything between the first and
  last invisible character goes inside the mask, and that collateral is the
  point: text glued inside a hidden-text run is part of the run. Three things
  were deliberately NOT changed: the cap (20 — now counting segments, so a REDACT
  with more than 20 separate hidden segments still leaves the tail; pinned and
  documented), the severity model (one medium rule still means REDACT, not
  BLOCK), and every other rule. The one same-class side effect: digits between
  two bidi controls (Trojan Source) are now masked with the controls.
- Confused me:
- Interview answer I can now give: (Pi's draft — make it yours) "Our benchmark used
  to pass a case because a `[REDACTED]` token appeared somewhere. I made it check
  what the agent could still read, and the first thing it showed was a weakness in
  a 'passing' case: zero-width text masked one character at a time. The fix was
  smaller than the detection — group the matches into the run the model reads, mask
  that — and the test came first."
- Tomorrow: B2 (`tools/list` fields + the description budget fail-closed), then decide
  on extra golden cases (B1d error frame, `resource_link` name/title, REDACT in a
  hidden field).

## Day 7 — Dec 2 (review B2 — a tool definition is more than its description)
- Built: the B2 fix. The content scan of a `tools/list` response used to read ONE field,
  `description`; title, annotations, schema text (nested property descriptions,
  enum/default strings), `_meta` and `icons` passed with no verdict at all — confirmed over
  the real wire with a FastMCP server — a tool without a description was skipped, and an
  over-budget description was flagged but forwarded intact, in enforce and monitor alike.
  Now every string value of a definition except `name` is a leaf in ONE buffer per
  definition (same 100 k budget, same fail-closed rule as results), addressed
  `<tool>.<path>`; enforce withholds every hit-bearing field (several poisoned fields cannot
  hide one another), masks secrets in place, and withholds an uninspectable definition whole;
  the fingerprint covers every scanned field, so a metadata-only rug pull is a redefinition.
  Tests first: 31 (26 red on the old tree, 5 controls green). Benchmark 27 → 32 (E13
  metadata, E14 budget, E15 metadata rug pull, M8, C9): 15/15 · 8/8 · 0/9 · 9/9; the same
  labs and script on the pre-B2 tree 12/15 · 7/8. 204 tests green. Review repro B2a–c "not
  reproduced"; 4 of 15 remain (C1–C3).
- Learned (own words): "the mcp client listed the tools twice on its own after the change
  notification, and the second time my proxy let the rugged tool through — because the
  fingerprint had already accepted the new version as the baseline. The harness knew
  something my design didn't: a quarantine has to hold on EVERY listing, not the first one
  after the change." Also: my first pre-fix benchmark run crashed instead of reporting a
  failure — a benchmark that cannot say "fail" is not a benchmark; it got a `why` and the
  printer got `.get`.
- Learned (wording accepted from Pi's explanation — retell it in your own words before
  relying on it): B1 and B2 are the same lesson at two layers. B1 said "what the agent
  reads is every string of the result"; B2 says "what the agent reads is every string of
  the tool definition" — title, annotations, the schema's own text. The machinery did not
  change: the same leaf walk, the same one buffer, the same budget and fail-closed rule as
  a result, pointed at the tool instead of at `result`. Three things were deliberately
  kept: `name` is an identifier, never scanned and never rewritten (a hostile name passes —
  documented); the budget is now per definition, so a short description next to a huge
  schema is over budget (the same accepted cost as D3); and the per-rule caps and
  severities are untouched. The rug-pull change is a correction the golden case forced: a
  quarantined tool is replaced by a stub — name, warning, empty schema — on every listing,
  so no rugged field reaches the agent even when the client re-lists by itself.
- Confused me:
- Interview answer I can now give: (Pi's draft — make it yours) "A tool definition is
  attacker-controlled text in every field, not just the description. We scanned one field;
  I made the scan cover every string except the name, in one buffer per definition with the
  same budget and fail-closed rule as a result, and the fingerprint cover the same fields.
  The first golden case then showed the client re-listing by itself and the quarantine
  lapsing — fixed, and that is now a test."
- Tomorrow: C1–C3 (batches, unparseable lines, server-initiated messages — the last review
  group), then stop adding detection: monitor mode on real tools for a week, an external
  attack set, release checklist.
