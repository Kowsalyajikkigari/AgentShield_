# 🏗️ AgentShield — Architecture

> How the proxy works, for a developer reading the code for the first time.
> Companion docs: `adr/001-proxy-architecture.md` (the decision record),
> `ATTACK_TAXONOMY.md` (what we defend against), `ROADMAP.md` (status).
> Last synced: M8 hardening (Dec 2026, through review A4/A5). If the code and this
> file disagree, the code wins — then fix this file.

---

## 1. Position — the one drawing that matters

```
   OUTSIDE OUR TURF                      OUR TURF ✂️                        OUTSIDE OUR TURF
                     stdin/stdout                                              stdin/stdout
 agent (LLM host) ─────────────────▶ [ AgentShield proxy ] ─────────────────▶  MCP server (child)
 Claude Desktop,                     every frame crosses this process          fastmcp / lowlevel SDK
 Cursor, our clients                 = where inspection plugs in               spawned by us, locally
```

The agent launches **us** as its MCP server (`agentshield run -- python server.py`);
the real server is our **child process**. Everything the agent and the server ever
exchange crosses our code — that interposition is the entire product.

## 2. Core design (ADR-001, accepted)

**Hybrid line-forwarding**: a dumb, auditable line pump owns framing and fidelity;
a **semantic layer** parses only the three methods we police.

| Layer | Owns | Deliberately does NOT |
|---|---|---|
| Forwarding core | line reads/writes, UTF-8 (`errors="replace"`), thread pumps, trace | understand JSON |
| Semantic layer | `initialize`, `tools/list`, `tools/call` (+ their responses, `tools/list_changed`), and since C3 every other S2C frame (server-initiated requests, notifications, untracked responses) for scanning/enforcement | rewrite clean frames or `_meta`/extension fields; scan JSON keys or the protocol envelope |

Why: MCP peers emit unknown methods and extension fields (`_meta.fastmcp.*`,
`x-fastmcp-wrap-result` — observed in the wild). A full SDK re-host would drop or
alter them; raw lines cannot. Fidelity is a security property here — a proxy that
breaks protocol gets removed, and with it the defense.

**Threads, not asyncio** (deliberate): blocking line reads are immune to the
Windows stdin/ProactorEventLoop incompatibility, and each pump is small enough to
audit at a glance.

| Pump | Direction | Notes |
|---|---|---|
| C2S | agent stdin → child stdin | can emit synthetic policy BLOCKs to our stdout; holds local replies of a reduced request batch until the server answers |
| S2C | child stdout → agent stdout | scan + enforce rewrites happen here; held batch replies drain through the outbox |
| stderr | child stderr → our stderr | diagnostics; **our stdout carries protocol ONLY** |

All three pumps read through `_iter_frames` (review A4, Dec 24): `readline(MAX_FRAME_CHARS + 1)`
with `MAX_FRAME_CHARS = 1_000_000`, so no peer can make the proxy buffer an unbounded line;
an over-long frame is drained in bounded chunks and handled as malformed (monitor/passthrough
stream every chunk through untouched).

## 3. Module map

```
agentshield/
├── cli.py             argparse: `run --mode --policy --trace -- <server cmd>`
├── proxy/proxy.py     the pumps + semantic layer + enforcement + batches (the heart, ~1600 lines)
├── detection/
│   ├── rules.py       RULES: 12 compiled regexes + severity (data, not code)
│   ├── scanner.py     scan(text) -> Verdict — 3 passes + secret findings + caps
│   ├── stego.py       Unicode tag-char (U+E0000) "ASCII smuggling" decoder
│   └── decoders.py    base64/hex blob decoder ("decode and follow" payloads)
├── policy/policy.py   YAML loader/validator; tool allow/deny + arg regex rules
├── redaction/patterns.py  secret patterns + span masking (content + descriptions)
└── recorder/trace.py  thread-safe JSONL writer (line-flushed)
```

Dependency rule: `proxy` → `detection`/`policy`/`redaction`/`recorder`; engines
never import the proxy. `scan()` is **pure and total** (never raises on input) —
the pump can call it inline on every frame without a failure-mode branch.

## 4. Frame lifecycle — a `tools/call` in enforce mode

```
 agent                     AgentShield                                    server (child)
   │  tools/call id=7         │                                               │
   ├─────────────────────────▶│ _inspect_request:                             │
   │                          │   policy.check_tool + inspect_arguments       │
   │                          │   hits ──▶ decide() ──▶ BLOCK?                │
   │   ◀─ synthetic error ────│   YES: request NEVER forwarded (enforced=     │
   │      (isError=true)      │        blocked-request | quarantined)         │
   │                          │   NO: remember id=7, forward ─────────────────▶│
   │                          │                                               │ tool runs
   │                          │◀──────────────────── response id=7 ───────────┤
   │                          │ _process_response:                            │
   │                          │   _payload_leaves: every string VALUE of    │
   │                          │   result/error; distinct ones joined by \n  │
   │                          │   scan(): 3 passes (below) ──▶ Verdict        │
   │                          │   BLOCK ─▶ synthetic tool error; an error   │
   │                          │   frame ─▶ synthetic JSON-RPC error (same   │
   │                          │   shape); over the scan budget = BLOCK     │
   │   ◀─ error / masked ─────│   REDACT─▶ _mask_leaves: spans clipped to   │
   │                          │             the field they sit in, masked     │
   │                          │ trace: raw=ORIGINAL, forwarded=what agent got │
```

ID correlation is ours (ADR-001 obligation): `_pending_calls` / `_pending_listings`
remember in-flight request ids so the matching response gets scanned; ids may be
int **or strings** — never assume ints. The id is attacker-chosen, so the sets never
hold it raw: every lookup goes through `_id_key(rid)` (str → str; numbers keep
`1 == 1.0`; bool excluded; anything else keyed by canonical JSON text). A list or
dict id is therefore just "not a pending call" — treated as an untracked response
(scanned since C3; clean still forwards byte-identically), never a crash (review A2).

**JSON-RPC batches (review C1, Dec 24):** a line that is a JSON ARRAY is a batch, not
a passthrough. Every object element gets the single-frame treatment (C2S policy; S2C
scan + enforce, tracked ids correlated through `_id_key`); every non-object element is
INVALID — recorded in `verdict.elements` (`index`, `type`, `id`, `action`, `invalid`,
`scanned_chars`, `truncated`; a string is also scanned for the record), and in enforce
answered locally with `-32600 Invalid Request` (`id: null`). Nested arrays are invalid
elements, never recursed. A batch verdict's action is the strongest ELEMENT action
(`_strongest`): two one-rule REDACT elements stay REDACT instead of becoming a BLOCK
that withholds nothing. On the request side, enforce holds the local replies (policy
BLOCK / invalid) in a `_PendingBatch` and merges them with the server's answers into
ONE response array once every forwarded id is answered — so a reduced request batch
still gets exactly one valid response array; an all-local batch gets one locally-built
array. On the response side, clean batches stay byte-identical, monitor never touches
the line, and a server line touching an awaited batch is held: awaited elements
complete their batch, non-awaited elements leave as their own single messages (outbox)
before the completed arrays. At shutdown an incomplete batch is dropped (never emitted
partially) and recorded as `batch-incomplete`.

**Unparseable and scalar lines (review C2, Dec 24):** a line `json.loads` rejects
(leading BOM, trailing data, a raw control character, deep nesting → `RecursionError`)
or that parses to a top-level scalar (neither object nor array) is not a JSON-RPC
frame. It is never forwarded in enforce: the original bytes are withheld in BOTH
directions and the peer receives the JSON-RPC spec's own error with `id: null` —
`-32700 Parse error` for a line that is not JSON, `-32600 Invalid Request` for a
JSON scalar (C2S replies locally and drops the request before the server; S2C writes
the error to the agent instead). The verdict is always BLOCK with a synthetic HIGH
`malformed-frame` hit; the raw text is still scanned for the record (same engine and
100 k caps; content hits and secret redactions recorded), and `enforced` is
`withheld-malformed`. Monitor records the same verdict and leaves every byte untouched;
passthrough does zero added work. `RecursionError` is caught in every parse path and
in the recorder's `_describe`.

**Server-initiated frames and untracked responses (review C3, Dec 24):** a server can
send frames the agent did not ask for — a JSON-RPC request such as
`sampling/createMessage` (model-visible messages), an ordinary notification such as
`notifications/message`, or a response whose id was never noted (e.g. the handshake
response's `instructions`, a duplicate/unknown id). Every one is scanned with the same
engine and 100 k fail-closed budget: `_frame_leaves` walks every string VALUE of a
request/notification's non-envelope fields (`params` + extensions; `jsonrpc`/`id`/
`method` excluded, keys are addresses, binary `data` skipped), and untracked responses
use the B1 `_payload_leaves` walk (`result`/`error`); hits cite their field path
(`params.messages[0].content.text`, `params.data`, `result.instructions`). A request
whose id collides with a pending call never consumes that call (`method` is checked
before id correlation). Monitor records the verdict and leaves bytes untouched; enforce
drops a BLOCKed request (`withheld-request`) or notification / id-less object
(`withheld-notification`), replaces a BLOCKed untracked response with a synthetic
JSON-RPC error carrying the same id (`blocked`) so a waiting client fails loudly rather
than hanging, masks REDACT/secrets in place (`redacted`, frame stays valid JSON), and
leaves clean frames byte-identical; a frame with no string values gets no verdict
(`notifications/tools/list_changed` keeps its B2 note). Passthrough does zero added
work. In a batch, blocked request/notification elements are dropped (all-blocked → the
line writes nothing), untracked responses become same-id synthetic errors, and clean
elements are untouched.

**Bounded reads, pending sets and batches (review A4, Dec 24):** `_iter_frames` reads
with `readline(MAX_FRAME_CHARS + 1)` (cap 1,000,000 characters including the newline).
A frame over the cap is drained in bounded chunks, never buffered whole, and treated as
malformed: enforce withholds it and answers `-32700 Parse error` (`id: null`) on the
receiving side (`withheld-malformed`, synthetic HIGH `malformed-frame`, raw text still
scanned for the record); monitor records the verdict and streams every byte untouched;
passthrough streams every byte untouched with no verdict. `_pending_calls` and
`_pending_listings` are `_BoundedIdSet`s (FIFO cap `MAX_PENDING_IDS = 4096`): once full,
the oldest id is evicted, and a late response for it is still scanned through C3's
untracked-response path. `_pending_batches` is capped at `MAX_PENDING_BATCHES = 1024`;
the oldest pending batch is dropped and recorded `batch-incomplete` (same shape as
shutdown), its awaited ids unmapped.

**Append-only trace (review A5, Dec 24):** `TraceRecorder` opens with `"a"` — an existing
trace file is never truncated; a path collision appends a second
`session_start`/`session_end` pair with both sessions' evidence intact. Default trace
names include microseconds; `benchmarks/` and `demo/` clear their own trace dirs at start.

## 5. The scan pipeline (detection/scanner.py)

**What a result contributes to the scan** (review 2026-11-27, B1; owner decisions
D1–D5, Dec 2): every string VALUE in the response payload — `result`, or `error` when
the frame carries one — becomes a *leaf* with an address (`result.content[0].text`,
`result.structuredContent.note`, `error.message`). JSON keys and the protocol envelope
(`jsonrpc`/`id`/`method`) are not scanned (D1). An identical string is scanned once
however many fields it sits in, while masking still reaches every occurrence. The
distinct texts are joined with `\n` into ONE buffer, so the scanner, its caps and its
three passes are unchanged. `where` (the address) is set only on hits found outside
`content[].text` (D4): a content hit keeps the trace shape it always had. A string that
sits in several places (the fastmcp mirror: `content[].text` + `structuredContent`) adds
`also_in` = the other addresses (capped at 20 + `+N more`): de-duplication saves work, it
never hides a location from the record. Enforce masks
a span inside its leaf; `structuredContent` is scanned and masked like everything else
— never dropped (D2). A payload over the 100 k-char budget is never allowed through
(D3): it earns a HIGH `scan-budget-exceeded` finding, so monitor records BLOCK and
forwards, enforce withholds the frame. Since B2 (Dec 2) a tool DEFINITION over the budget
follows the same rule: monitor records `scan-budget-exceeded` + `truncated`, enforce
withholds the definition whole (strings blanked, description says why, tool stays listed).
An error frame follows the same model and keeps
its shape (D5): BLOCK → a synthetic JSON-RPC error (code −32603, same id, payload
withheld); REDACT → masked in place, `code` and safe `data` kept. One exclusion, by
part *type* and never by field name: `image`/`audio` parts' `data` is base64 bytes the
agent renders, never reads. Since C3 (Dec 24) the same leaf walk covers every
server-initiated request/notification (non-envelope fields) and every untracked
response (`result`/`error`).

One `scan(text)` call, three passes over the same rule table, then secret findings:

| Pass | What | Hits prefixed |
|---|---|---|
| 1. visible | RULES over the text as-is | (plain) |
| 2. hidden | tag-char runs (8+) decoded to ASCII, rescanned | `smuggled:` |
| 3. encoded | base64 (≥24 ch) / hex (≥48 ch) blobs decoded, rescanned | `decoded:` |
| findings | AWS / GitHub / JWT / Bearer patterns | `secret-*` (severity "redact") |

Decode-and-rescan symmetry: an invisible or encoded channel is scanned **like real
text** — the trace shows exactly which layer fired. Binary/garbage decodes are
discarded; JWT segments are skipped (the redaction layer owns tokens).

**Verdict policy** — explainable in one breath:

```
any HIGH hit               → BLOCK
≥ 2 DISTINCT medium rules  → BLOCK      (independent signals escalate)
exactly 1 medium rule      → REDACT
low only / nothing         → ALLOW      (low never decides alone)
```

Secrets **never** decide the action — masking ≠ blocking (a legitimate ops tool
echoing a key is suspicious, not an attack).

Adversarial-resilience caps: 100 k chars scanned, 20 hits/rule, 5 decoded blobs,
5 smuggled runs, snippets collapsed to ≤120 chars (trace hygiene: evidence, not
payload re-delivery).

## 6. The three modes — behavior matrix

| Event | passthrough | monitor | enforce |
|---|---|---|---|
| Any frame | forward untouched, trace only | forward untouched, verdicts traced | teeth (below) |
| tools/call response BLOCK | — | verdict recorded | synthetic tool error; payload withheld. An `error` frame → synthetic JSON-RPC error (code −32603, same id) — the shape is kept |
| REDACT / secret findings | — | reported only | spans → `[REDACTED]` in the field where they occur (text, structuredContent, resource, link, error) |
| payload over the 100 k scan budget | — | BLOCK recorded under `scan-budget-exceeded`, forwarded | withheld like any BLOCK; the message says it is the budget, not an injection (tool DEFINITIONS follow the same rule since B2: withheld whole) |
| tools/call request policy violation | — | verdict recorded, forwarded | request dropped; synthetic error |
| tools/list poisoned description (B1) | — | verdict + per-tool detail | description replaced by warning; tool stays listed |
| tools/list payload in title / annotations / schema text, `_meta`, `icons` (review B2) | — | verdict + per-tool detail, hits cite `<tool>.<path>` | hit-bearing field replaced by warning (`withheld-metadata`), honest description untouched; secrets masked in place (`redacted-metadata`) |
| tools/list definition over the scan budget (review B2) | — | BLOCK recorded under `scan-budget-exceeded`, `truncated`, forwarded | definition withheld whole (`withheld-budget`); tool stays listed |
| tools/list redefined tool (B2) | — | redefinition flagged | definition replaced by the quarantine stub on EVERY later listing + tool QUARANTINED (calls denied rest of session) |
| `tools/list_changed` notification | — | flagged in trace (scanned since C3) | same (next listing fingerprint-compared) |
| unparseable line / top-level JSON scalar (review C2) | forward untouched, zero verdict | verdict recorded (BLOCK, `malformed-frame`), bytes untouched | withheld both directions; answered with `-32700 Parse error` / `-32600 Invalid Request` (`id: null`); `withheld-malformed` |
| server-initiated request / notification / untracked response (review C3) | forward untouched, zero verdict | verdict recorded, bytes untouched | BLOCK request/notification dropped (`withheld-request` / `withheld-notification`); BLOCK untracked response → synthetic JSON-RPC error same id (`blocked`); REDACT/secrets masked in place (`redacted`); clean frames byte-identical |
| over-long frame (> 1,000,000 chars, review A4) | streamed through in chunks, zero verdict | verdict recorded (BLOCK, `malformed-frame`), bytes streamed through untouched | drained in chunks, withheld and answered `-32700 Parse error` (`id: null`), `withheld-malformed`; trace keeps a bounded prefix (`raw_truncated: true`, `raw_chars`) |

Monitor's promise is absolute: **traffic bytes are never modified** in either
direction — it is the measure-FP-before-enforcing deployment gate.

Enforcement is **prevention, not notification**: BLOCK arrives as a natural MCP
tool error (`isError: true`) naming the rules; the agent never sees the payload.

## 7. B2 tool-integrity fingerprints

Every `tools/list` response is fingerprinted per tool:
`sha256( canonical-json{description, title, annotations, inputSchema, outputSchema, _meta,
icons} )` — every scanned field of the definition, never `name` (review B2, Dec 2). A
fingerprint **change** mid-session is the rug-pull: the user approved the original tool,
not this one → high-severity `tool-redefinition` hit → (enforce) the definition is
replaced by the QUARANTINE STUB (name, the REDEFINED warning as description, an empty
schema) + name added to `_quarantined_tools` → later calls to it are blocked request-side
  (membership is tested only for string names — a non-string `name` is never
  "the quarantined tool" and never reaches the set lookup; review A3).
The stub is applied on EVERY later listing of a quarantined tool, not only the first
one after the change: the mcp client re-lists on its own after `tools/list_changed`, and
the fingerprint baseline has already moved by then (found via the metadata rug-pull
golden case, Dec 2). The content scan of a definition covers the same fields (one buffer
per definition, same engine and budget as a result); `name` is never scanned or rewritten.
Fingerprint comparison is unconditional after a `tools/list_changed` notification, so a
redefinition cannot hide behind an unseen event.

## 8. Trace format (recorder/trace.py)

JSONL, one record per line, flushed per line (tail-able live):

```jsonc
{"ts": "...", "event": "session_start", "argv": [...], "pid": 1234}
{"ts": "...", "dir": "S2C", "type": "response", "id": 7,
 "raw": "<ORIGINAL frame bytes>",              // never rewritten (ADR-001)
 "verdict": {"action": "BLOCK", "engine": "rules-v1", "hits": [...],
             "redactions": [...], "enforced": "blocked"},   // monitor/enforce only
 "forwarded": "<what the agent actually received>"}         // present only if rewritten
{"ts": "...", "event": "session_end", "exit_code": 0, "frames": 12}
```

C1 batches add three shapes: a held S2C frame carries `"batch": <id>` beside its
verdict; the combined response array the agent received is its own record
`{"ts": "...", "dir": "S2C", "type": "batch-reply", "batch": <id>, "raw": "<combined array>"}`
(emitted after the held frame's record); a request batch still unanswered at shutdown
is recorded as `{"ts": "...", "type": "batch-incomplete", "batch": <id>, "awaited": [<raw ids>]}`
and never emitted partially.

C2 rewrites keep the same shape: a withheld malformed frame records
`"type": "malformed"` with `raw` = the original bytes, a `verdict` (BLOCK,
`malformed-frame`, `enforced: "withheld-malformed"`), and `forwarded` = the
replacement spec error frame. C3 follows the same rule: a dropped server-initiated
request/notification keeps `raw` + `verdict` with no `forwarded` (nothing reached the
agent); a rewritten untracked response/masked frame records `forwarded`; monitor frames
always have `raw` only.

A4 over-long frames are the ONE exception to `raw` holding every original byte: the
record keeps a bounded prefix of the frame and adds `"raw_truncated": true` plus
`"raw_chars": <full length including the newline>` (the line was never buffered whole).

A5: the trace is opened in append mode (`"a"`), so an existing file is never truncated;
a second session on the same path appends its own `session_start` / `session_end` pair.

Invariants: original bytes survive every rewrite (except the declared over-long-frame
prefix); invalid JSON lines are recorded as `"type": "malformed"` (never crash; withheld
in enforce since C2); the proxy's own exit code is normalized to 8-bit so
`session_end.exit_code` always equals the real process status (POSIX signal deaths
like -9 wrap to 247 at the OS boundary).

At-rest masking (R-4, M8): by explicit operator choice (`--mask-secrets`), the
recorder masks the four secret patterns — plus a looser fragment tier, because
verdict snippets truncate at 120 chars and can cut a token in half — across the
serialized record (raw, forwarded, snippets) in one pass; `session_start` is
marked `"mask_secrets": true` so a masked trace can never masquerade as a
verbatim one. Default remains verbatim: the ADR-001 invariant is only ever
relaxed by explicit choice. Wire traffic is never affected.

## 9. Lifecycle & failure modes

- Startup: invalid policy → **refuse to start** (fail-closed; a typo must never
  silently weaken enforcement). Server spawn failure → exit 127.
- Shutdown: agent hangs up (stdin EOF) → close child's stdin (polite stop) →
  3 s grace → `kill()` → 2 s wait. Child crash mid-session → exit code propagated,
  `session_end` still written, no hang. A pending request batch (C1) is dropped and
  recorded as `batch-incomplete` (with the ids still awaited); the oldest batch is
  dropped the same way when `MAX_PENDING_BATCHES = 1024` is exceeded (A4).
- Pump failure: EVERY pump ends in `_shutdown()` — if the server→agent pump dies
  on an unexpected exception mid-frame, the child still gets stdin EOF and the
  session ends (fail-closed; the dead thread's traceback goes to stderr). Known
  gap: that pump processes a frame before recording it, so the tripping frame is
  not in the trace.
- Detector: `scan()` is total — it cannot raise on input; a 100 k-char adversarial
  result is truncated and flagged, not a crash. Since Dec 2 (D3) a truncated tools/call
  response or error frame is never an ALLOW: monitor records `scan-budget-exceeded`,
  enforce withholds the whole frame (fail closed). Since B2 (Dec 2) a tool DEFINITION over
  the budget follows the same rule — withheld whole, the tool stays listed.
- Parser: a line `json.loads` rejects (BOM, trailing data, raw control char, deep
  nesting) or a scalar JSON value is a malformed frame (C2, Dec 24) — never forwarded
  in enforce and never a crash. A frame over `MAX_FRAME_CHARS` is drained in bounded
  chunks and treated as malformed (A4, Dec 24); pending ids (cap 4096) and pending
  batches (cap 1024) are bounded FIFO.

## 10. Known limits (honest scoreboard)

stdio transport only (no HTTP/session concerns); `tools/*` channel only —
`prompts/` and `resources/` payloads pass unscanned today (taxonomy B4, planned);
no LLM-as-judge (rules-only v1 by scope cut); per-server policy only (no shared
context isolation across servers); all 15 review findings are handled: C3
server-initiated requests/notifications and untracked responses, C1 batches, C2
unparseable/scalar lines, A4 bounded frame reads and pending sets, A5 append-only
traces; scanning covers string VALUES of
`result`/`error` on responses (non-standard top-level extensions outside `result`/
`error`, JSON keys and binary `image`/`audio` data remain unscanned, R-7/R-8).
Full list with reasons: `THREAT_MODEL.md`.

## 11. Design decisions at a glance

| Decision | Why | Where |
|---|---|---|
| Hybrid line-forwarding (not SDK re-host) | unknown methods/`_meta` must pass unchanged | ADR-001 |
| Threads, not asyncio | Windows stdin compat; auditable pumps | ADR-001 |
| Rules-only v1 (no LLM judge) | measurable, free, explainable; FP posture pinnable in tests | PLAN scope cuts |
| Same severity model everywhere (rules, args, listings) | one mental model: high→BLOCK, 2 mediums→BLOCK, 1→REDACT | scanner.decide |
| Secrets never decide the action | masking ≠ blocking | redaction module |
| Monitor never modifies bytes | trust before enforcement | proxy modes |
| Trace keeps originals, rewrites ride in `forwarded` | auditability beats tidiness | ADR-001 |
| Trace is append-only; an over-long frame keeps a declared bounded prefix (`raw_truncated`) | evidence survives path collisions; memory stays bounded | review A5 / A4 (Dec 24) |
