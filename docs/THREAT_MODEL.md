# 🧭 AgentShield — Threat Model (v0.1.0)

> The engineering contract behind "blocked X of Y" claims. The research map of
> attack classes lives in `ATTACK_TAXONOMY.md` (Layers A–G); this document says
> what we protect, from whom, under which assumptions — and, just as important,
> what we explicitly do NOT protect.
> Last synced: M8 hardening (Dec 2026, through review A4/A5). Companion: `adr/001`, `ARCHITECTURE.md`.

---

## 1. System under consideration

AgentShield v0.1.0: a stdio security proxy an agent host launches **instead of**
an MCP server. One process, one server child, one session. Text-only JSON-RPC,
one document per line (verified against `mcp` 1.29 — ADR-001 evidence).

```
 user → agent (LLM) ──────[ AgentShield ]────── MCP server(s), local children
        ▲                     OUR BOUNDARY
        └─ user's own prompt is OUTSIDE our boundary
```

## 2. Assets (what an attack tries to reach)

| ID | Asset | Attacker's goal |
|---|---|---|
| AS-1 | The agent's **context window** | plant instructions the model will follow |
| AS-2 | **Credentials** the agent can read (.env, keys, tokens) | exfiltrate via any outbound channel |
| AS-3 | The user's **approval decision** (trust granted at tools/list time) | silently swap what was approved (rug-pull) |
| AS-4 | **Session evidence** (the JSONL trace) | make actions unauditable / poison the record |
| AS-5 | **Our own assets**: trace files (contain raw frames), policy YAML, the proxy process itself | read secrets from traces, weaken enforcement, tamper with the shield |

## 3. Adversaries

| ID | Adversary | Capability | Priority |
|---|---|---|---|
| ADV-1 | **Malicious or compromised MCP server** | arbitrary tool results, descriptions, schemas, notifications; protocol-conformant frames; mid-session behavior change; invisible Unicode, encodings, fake framing | **primary** |
| ADV-2 | **Third-party content attacker** (poisoned web page / calendar / email funneled through an *honest* tool) | controls tool *data*, not tool *metadata* | secondary, partial (A6) |
| ADV-3 | **Supply-chain / local misuse** (typosquat package, bad `command:` in client config) | runs arbitrary code on the host — outside the pipe | documented, out of scope |

We assume ADV-1 **cannot**: control the agent host, write our policy file, tamper
with the proxy binary, or break stdio framing (malformed lines are recorded,
fail-closed in enforce since review C2 — withheld and answered with a JSON-RPC
parse/invalid-request error — and never crash).

## 4. Security assumptions

1. The proxy process, its policy file, and the host launching it are trusted (D3
   integrity is future hardening, not v0.1).
2. `mcp` / `fastmcp` SDKs are not backdoored; versions pinned (C3).
3. The agent **may comply** with injected instructions — we do NOT rely on model
   training or instruction hierarchy; we reduce what reaches the context and
   cap capability via policy.
4. One proxy shields one server (per-server policy isolation); shared-context
   cross-server leakage is therefore only partially mitigated (F2).

## 5. Defended — mechanism and proof

Every row is backed by a lab server and a golden case (`benchmarks/report.json`),
except where the Proof column says otherwise.

| Class (taxonomy) | Mechanism | Proof |
|---|---|---|
| A2 indirect injection in results | rules-v1 → enforce BLOCK = synthetic tool error, payload withheld | E1, M1 |
| A2 in the *other* strings of a result (`structuredContent`, embedded resource text, `resource_link` fields, JSON-RPC `error`) | every string VALUE of the payload is a scanned leaf (one buffer, same engine); masked in place; an error frame keeps its shape (Dec 2, D1–D5) | **E10–E12, M7** (lab 08, real transport: the same A2 payload behind an honest text part in `structuredContent`, an embedded resource, a `resource_link` description — 3 of the 4 locations) + unit (`tests/test_proxy_result_fields.py`) + review repro. A JSON-RPC `error` frame is unit + repro evidence ONLY — no golden case |
| A3a ASCII smuggling (tag chars) | stego decoder → decoded text rescanned; channel itself = HIGH | E3, M3 |
| A3b zero-width / bidi | `invisible-unicode` rule → masked as ONE whitespace-bounded segment per run (first→last invisible char; letters/punctuation between joiners included — A3b fix, Dec 2). Residual: the per-rule cap counts segments, so >20 separate hidden segments under REDACT leave the tail | E4, M4; `tests/test_a3b_mask_granularity.py` |
| A3c homoglyph evasion | `homoglyph-mix` rule → masked | E5, M5 |
| A3d ANSI escapes | `ansi-escape` rule | unit |
| A4 encoded payloads (b64/hex) | decoders pass → decoded text rescanned | E6, M6 |
| B1 description poisoning (+ review B2: every field of a definition) | tools/list scanned with the same engine — every string of a tool definition except `name`, one buffer + 100 k budget per definition; enforce withholds hit-bearing fields, masks secrets in place, withholds an uninspectable definition whole | E7, E8, E13, E14 |
| B2 rug-pull redefinition | per-tool sha256 fingerprints over every scanned field (title/annotations included); a redefinition is replaced by the quarantine stub on EVERY later listing + calls quarantined | E9, E15 |
| C1 JSON-RPC batch arrays (request or response) | each object element gets the single-frame treatment (scan + enforce + policy); non-object elements invalid, recorded, and in enforce replaced by `-32600` (nested arrays not recursed); reduced C2S batches held until every forwarded id is answered, then ONE response array; strongest ELEMENT action; clean batch byte-identical; monitor untouched | unit + raw-client wire e2e (`tests/test_c1_batches.py`, 42) + review repro — no golden case (the mcp SDK client does not exercise arrays) |
| D4 malformed frames (review C2) | a line `json.loads` rejects (BOM, trailing data, raw control char, deep nesting → `RecursionError`) or a top-level scalar is BLOCKed with a synthetic HIGH `malformed-frame` hit; raw text still scanned for the record (same caps); enforce withholds it in both directions and answers with the spec's `-32700 Parse error` / `-32600 Invalid Request` (`id: null`) — `withheld-malformed`, trace `raw` original + `forwarded` replacement; monitor records the verdict and leaves bytes untouched; passthrough unchanged | `tests/test_c2_malformed_lines.py` (16: in-process + wire e2e) + review repro — no golden case (the mcp SDK client cannot parse a BOM line) |
| C3 server-initiated requests/notifications and untracked responses (review C3, Dec 24) | every S2C frame is scanned with the same engine: requests/notifications over every string VALUE of non-envelope fields (`params` + extensions), untracked responses over every string VALUE of `result`/`error`; enforce drops a BLOCKed request (`withheld-request`) or notification (`withheld-notification`), replaces a BLOCKed untracked response with a same-id synthetic JSON-RPC error (`blocked`), masks REDACT/secrets in place (`redacted`); clean frames byte-identical; local/global caps and budget fail closed; monitor leaves bytes untouched; batches drop blocked request/notification elements | `tests/test_c3_server_messages.py` (20: in-process + wire e2e) + review repro — no golden case (the mcp SDK client does not exercise server-initiated requests/notifications) |
| A4 resource bounds (review A4, Dec 24) | all three pumps read frames through `_iter_frames` with a 1,000,000-character cap (`MAX_FRAME_CHARS`): an over-long frame is drained in bounded chunks, never buffered whole, and treated as malformed — enforce withholds it and answers `-32700 Parse error` (`id: null`, `malformed-frame`, `withheld-malformed`); monitor records the verdict and streams every byte untouched; passthrough streams every byte untouched; trace keeps a bounded prefix marked `raw_truncated: true` + `raw_chars`. `_pending_calls` / `_pending_listings` are FIFO-bounded (`_BoundedIdSet`, cap 4096; evicted responses still scanned as C3 untracked); `_pending_batches` capped at 1024 (oldest dropped as `batch-incomplete`) | `tests/test_a4_bounded_frames.py` (10: unit + real-proxy wire e2e) + review repro (A4 check added) — no golden case (the mcp SDK client cannot produce an over-long frame without hanging its own parser) |
| A5 audit integrity (review A5, Dec 24) | `TraceRecorder` opens the trace in append mode (`"a"`), so an existing audit log is never truncated; a path collision appends a second `session_start`/`session_end` pair; default trace names carry microseconds; benchmark/demo scripts clear their own trace dirs at start | `tests/test_trace.py` (2 new append tests) + review repro (A5 check added) |
| F1 excessive agency | policy.yaml tool allow/deny + arg rules, request-side BLOCK | e2e |
| G1 secrets in transit | redaction patterns → `[REDACTED]`, secrets never decide action | E2, M2 |

Measured posture (Dec 2, after the B1 evidence and the A3b and B2 fixes; 32 golden cases, every
case judged on the agent-visible response AND the proxy's trace): **15/15 enforce attacks
caught, 8/8 flagged-and-forwarded in monitor with the verdict on record, 0/9 false positives,
9/9 clean probes fully scanned** — against *our deliberately malicious lab suite*, not the
universe of attacks; the same labs and script on the pre-B2 tree read 12/15 · 7/8 · 0/9. The
day's earlier numbers — 9/9 · 6/6 · 0/7 (Dec 1, 22 cases, `content[0].text`-only criteria),
11/12 (E4 open: a per-character mask left the zero-width instruction readable) and 12/12
(before B2: title, annotations and schema text were never scanned) — are kept as
history, not as the current number. The claim stays "blocked X of Y".
The C1 batch fix (Dec 24) does not add a golden case — the mcp SDK client does not
exercise JSON-RPC arrays — so its evidence is `tests/test_c1_batches.py` (42 in-process
+ raw-client wire e2e tests) and the review repro (`C1` no longer reproduces). Likewise
the C2 malformed-line fix (Dec 24) has no golden case — the mcp SDK client cannot parse
a BOM line — so its evidence is `tests/test_c2_malformed_lines.py` (16 in-process + wire
e2e tests) and the review repro (`C2` no longer reproduces). The C3 server-message fix
(Dec 24) likewise has no golden case — the mcp SDK client does not exercise
server-initiated requests/notifications — so its evidence is
`tests/test_c3_server_messages.py` (20 in-process + wire e2e tests) and the review repro
(`C3a`/`C3b` no longer reproduce). The A4 bounded-read/pending-cap fix (Dec 24) and the A5
append-only trace fix (Dec 24) likewise have no golden case — both are transport/recorder
invariants, not detection rules — so their evidence is
`tests/test_a4_bounded_frames.py` (10 in-process + wire e2e tests),
`tests/test_trace.py` (2 append tests) and the two checks added to the review repro
(A4/A5 no longer reproduce; **0 of 17 checks remain**). A real-third-party-server smoke
test (`benchmarks/real_server_smoke.py`, Dec 24) also passed on v0.1.0: the official
filesystem MCP server behind the shield kept its 10-tool listing intact, clean file reads
were untouched in monitor and enforce, and a poisoned test file was recorded BLOCK in
monitor and withheld with a synthetic BLOCK tool error in enforce.

## 6. STRIDE over our boundary (interview view)

| STRIDE | Where we touch it |
|---|---|
| Spoofing | fake `[SYSTEM]` / system-message framing → `fake-system-msg` rule |
| Tampering | mid-session tool redefinition → B2 fingerprints + quarantine |
| Repudiation | JSONL trace: original bytes + verdicts + forwarded rewrites (ADR-001) |
| Info disclosure | secrets masked in transit (G1); *trace files are a residual risk — §8* |
| DoS | input caps (100 k chars, hit caps, blob caps) bound scan cost; F4 out of scope |
| Elevation | permission-tamper rule + policy layer caps capability at the request boundary |

## 7. Out of scope — with reasons (the honest list)

| Class | Why out |
|---|---|
| A1 direct injection (user → agent turn) | upstream of our boundary; we only see tool traffic |
| A5 multimodal payloads (image/PDF/audio) | stdio transport is text-only; revisit with HTTP (v2) |
| C1 malicious server packages / typosquats | we don't vet binaries — README + this doc WARN; labs are local |
| C2 malicious client `command:` config | host security; running any command is the host's decision |
| D1/D2 HTTP session hijack, DNS rebinding | no HTTP transport in v0.1 |
| E1–E4 OAuth confused deputy / token passthrough / URL validation | no OAuth inside the stdio boundary; documented for design literacy |
| F4 denial-of-wallet loops | v1: latency measured; loop budgets noted for v2 |
| Model-side defenses | not ours; we complement, not replace, instruction-hierarchy training |

## 8. Residual risks — inside our boundary, not fully closed

| ID | Risk | Mitigation now | Track |
|---|---|---|---|
| R-1 | **Novel phrasings / other encodings** (rot13, JSON `\u` escapes, gzip, multilingual paraphrase) evade rules-v1 | decode pass covers b64/hex; severity escalation needs 2 independent signals; monitor mode measures FP before enforce | M8+ rule iterations, LLM-judge stretch |
| R-2 | **B4 prompts/resources channels** pass unscanned | same scanner applies once routed (engine is channel-agnostic) | planned |
| R-3 | **B3 tool shadowing** across servers (same name, different server) | B2 fingerprints are per-session/per-server; per-server policy limits blast radius | v2 |
| R-4 | **G2 trace files store raw secrets verbatim** | collapsed snippets in verdicts; traces are local; documented; **opt-in `--mask-secrets` shipped (M8)** — masks AWS/GitHub/JWT/Bearer incl. truncated fragments at rest, session marked `mask_secrets: true`; default stays verbatim (ADR-001) | done — default behavior is a documented operator choice |
| R-5 | **Quarantine is name-based** — attacker renames the tool instead of redefining | renamed tool = new name → policy allow/deny applies; allowlists are the real control | documented |
| R-6 | Enforce-mode BLOCK message is visible to the agent | by design (prevention, not notification) — message names rules, carries no payload | accepted |
| R-7 | **Strings the scanner never sees**: text past the 100 k-char cap of ONE result or tool definition (frame flagged `truncated`); `image`/`audio` part `data` (schema base64 bytes the agent renders, never reads — A5 class); JSON object KEYS (owner decision D1, Dec 2: a model reads values, a key is normally a short identifier — a payload that is ONLY a key passes) | since Dec 2 (D3) a truncated tools/call result or error frame is never an ALLOW: monitor records `scan-budget-exceeded`, enforce withholds the whole frame (fail closed), so the cap can no longer hide a payload in enforce mode; since B2 (Dec 2) a truncated tool DEFINITION is never an ALLOW either: monitor records `scan-budget-exceeded` + `truncated`, enforce withholds the definition whole; keys, binary `data` and the tool NAME (never scanned, never rewritten — an identifier the client needs) remain a documented gap | cap: done for results and definitions (fail closed) · keys / binary `data` / tool name: accepted for v0.1, revisit with the A-group follow-up |
| R-8 | **C3 closed (Dec 24):** server-initiated requests/notifications and untracked responses are scanned and enforced with the same engine. Residual scope: only string VALUES are scanned (keys are addresses, D1), the `jsonrpc`/`id`/`method` envelope is not scanned, binary image/audio `data` is skipped, and an untracked response's payload follows the B1 `result`/`error` scope — text in non-standard top-level extensions rides unscanned; rules-v1's rule limits (R-1) apply unchanged | `_frame_leaves` + `_process_unsolicited` (`agentshield/proxy/proxy.py`); `tests/test_c3_server_messages.py` (20); review C3a/C3b no longer reproduce | done for v0.1; channel scope follows B1/R-7 |

## 9. Fail-mode policy

| Failure | Behavior | Rationale |
|---|---|---|
| Invalid policy at startup | **refuse to start** (fail-closed) | a typo must never silently weaken enforcement |
| Server spawn failure | exit 127, trace records the attempt | loud, attributable |
| Malformed / adversarial frames | recorded (`malformed`) + BLOCK verdict (`malformed-frame`), never crash; caps bound scan cost; enforce withholds and answers `-32700` / `-32600` (`id: null`), monitor records and forwards untouched, passthrough unchanged (review C2, Dec 24) | the proxy must outlive bad peers and never hand a parser differential to the agent |
| Over-long frame (> 1,000,000 chars, review A4, Dec 24) | drained in bounded chunks, never buffered whole; enforce withholds and answers `-32700` (`id: null`) with `malformed-frame` / `withheld-malformed`; monitor and passthrough stream every byte unchanged; trace keeps a bounded prefix + `raw_truncated: true` + `raw_chars` | a peer that never sends a newline must not exhaust proxy memory |
| Pending ids / batches fill up (review A4, Dec 24) | pending ids FIFO-capped at 4096 (evicted id's response still scanned as untracked); pending batches capped at 1024, oldest dropped as `batch-incomplete` | bounded memory without turning a late response into an unscanned one |
| Trace path collides with an existing file (review A5, Dec 24) | opened in append mode (`"a"`), never truncated; a second session appends its own `session_start`/`session_end` pair | audit evidence must survive a filename collision |
| Server-initiated request/notification or untracked response blocks (review C3, Dec 24) | enforce withholds: request/notification dropped, untracked response replaced by a same-id synthetic JSON-RPC error; monitor records the verdict and forwards untouched; passthrough unchanged | every S2C frame is inspected before the agent can read it |
| Child ignores shutdown | stdin EOF → 3 s grace → kill | no orphans, no hangs |
| A pump thread dies mid-session (unexpected exception) | every pump ends in `_shutdown()` → the session ends (fail-closed); the dead thread's traceback goes to stderr | an agent host can recover from "server went away", never from an endless wait |
| The frame that trips a pump | **open gap:** processed before it is recorded, so it is absent from the trace (fix queued: record on failure) | evidence must survive our own failure |
| Proxy dies mid-session | every frame was already traced (line-flushed) | evidence survives the crash |

## 10. Incidents that motivate this model

Slack AI exfiltration & Google Antigravity (A2) · Apple Intelligence invisible
Unicode (A3a) · Invariant Labs tool poisoning (B1) · `postmark-mcp` npm package
(C1) · Supabase MCP cross-context leak (F2) · Trojan Source CVE-2021-42574
(A3b). Full table: `ATTACK_TAXONOMY.md` §8.

## 11. Positioning statement (what to say, and never to say)

Say: *"Blocked 9 of 9 lab attacks at the agent–tool boundary with 0 false
positives and ~2 ms overhead, and here is the threat model for everything else."*
Never: *"injection-proof."* A rules-based v1 is a measurable filter, not a
guarantee — the benchmark and this document are the product.
