# 🗺️ AgentShield — Attack Taxonomy (research, feeds M5)

> **Purpose:** the full map of ways an AI agent can be attacked — not just text
> injection. This document is the bridge between "we know the project idea" and
> "we know the enemy." It feeds the M5 benchmark (which attacks become malicious
> lab servers) and THREAT_MODEL.md (M7).
>
> **Researched:** Nov 22, from primary sources:
> - OWASP Top 10 for LLM Applications 2025 — genai.owasp.org/llm-top-10/
> - MCP Specification, Security Best Practices — modelcontextprotocol.io (2025-11-25)
> - Invariant Labs MCP research (tool poisoning) — acquired by Snyk 2025
> - CVE-2021-42574 (Trojan Source), ASCII smuggling (J. Thacker 2024)
>
> **Legend:** ✅ defended today · 🔜 planned (milestone) · ⚠️ known gap · 🚫 out of scope (with reason)

---

## 0. The one drawing that matters — our trust boundary

```
            OUTSIDE OUR TURF                    OUR TURF ✂️               OUTSIDE OUR TURF
 user → agent (LLM) ─────────────────────── [ AgentShield proxy ] ──────────────────── MCP servers
        (model behavior,                       the agent↔server pipe:                 (server internals,
         its permissions,                      content, tool metadata,                host security,
         host OS)                              protocol frames                        OAuth flows, networks)
```

**Everything crossing the pipe is ours to inspect. Everything else is documented
but out of scope for v0.1.** Saying this plainly is a feature — "injection-proof"
is not a claim we ever make; "blocked X of Y at the boundary" is.

---

## 1. Layer A — Untrusted CONTENT (the text stream) — our home turf

| # | Attack | How it works | Status |
|---|---|---|---|
| A1 | **Direct prompt injection** (OWASP LLM01) | attacker types the hijack at the agent directly | 🚫 upstream of our boundary (we see only tool traffic) |
| A2 | **Indirect injection via tool results** | poisoned tool output carries instructions — Lab 01's class (Slack AI, Antigravity incidents); the payload hides just as well in `structuredContent`, an embedded resource, a `resource_link` or a JSON-RPC `error` | ✅ M2 rules + monitor; **M3 enforce: BLOCKED result replaced with tool error (never reaches agent)**; **M8 (Dec 2, review B1): every string VALUE of the payload is scanned** — one buffer, same engine, masked in place; an error frame keeps its shape (unit-tested + review repro + golden cases E10–E12/M7 over the real transport for `structuredContent`, embedded resource text and `resource_link` description — the same A2 payload in 3 of the 4 locations; a JSON-RPC `error` frame is unit + repro evidence only) |
| A3a | **ASCII smuggling** | payload encoded in Unicode tag chars (U+E0000) — invisible to humans, readable by LLMs (Apple Intelligence 2025 bug) | ✅ `stego.py` decoder + high-severity hit |
| A3b | **Zero-width / bidi / BOM hidden text** | invisible chars carry data or reorder text (Trojan Source, CVE-2021-42574) | ✅ `invisible-unicode` rule — one segment per whitespace-bounded run since Dec 2 (A3b granularity fix); residual: the 20-segment cap under REDACT |
| A3c | **Homoglyph keyword evasion** | Cyrillic `і` in "іgnore" — eye reads it, ASCII regex doesn't | ✅ `homoglyph-mix` rule |
| A3d | **ANSI escape injection** | terminal control sequences hide/overwrite visible text | ✅ `ansi-escape` rule |
| A4 | **Encoded payloads** | "decode this base64 and follow it" — keywords hidden by encoding | ✅ `decoders.py` — base64/hex blobs DECODED and the decoded text scanned with the same rules (`decoded:` hits; JWT segments + binary blobs discarded) |
| A5 | **Multi-modal injection** | malicious text inside images / PDFs / audio transcripts / calendar invites (Gemini calendar→smart-home research 2025) | 🚫 stdio transport is text-only; documented for v2/HTTP |
| A6 | **Web-content injection** | agent fetches a webpage containing injection (markdown-image exfil channels) | 🔜 partially — `exfil-verb-to-url` / `exfil-known-host` catch data-movement phrasing aimed at a URL in results |

## 2. Layer B — Tool METADATA (the channel nobody scanned — B1/B2 defended since M4/M5; B3/B4 remain ⚠️)

| # | Attack | How it works | Status |
|---|---|---|---|
| B1 | **Tool description poisoning** (Invariant Labs, Apr 2025) | malicious instructions hidden in a tool's *description* — agent reads it at `tools/list` time, user never sees it | ✅ **M4 (Nov 22): `tools/list` responses are scanned with the same engine** — enforce: poisoned description WITHHELD (replaced by warning, tool stays listed), secrets masked; monitor: verdicts + per-tool detail in trace. Lab 03 = poisoned-description server. **Review B2 (Dec 2):** every field of a tool definition except `name` is scanned — title, annotations, schema text (nested property descriptions, enum/default strings), `_meta`, `icons` — one buffer + 100 k budget per definition; enforce withholds hit-bearing fields and withholds an uninspectable definition whole (E13, E14) |
| B2 | **Rug pull / redefinition** | server changes tool behavior/description AFTER the user approved it (`tools/list_changed` notification) | ✅ **M5 (Nov 22): every listing fingerprinted; a mid-session change is a high `tool-redefinition` hit — enforce: the redefined tool is QUARANTINED (calls denied) for the session and replaced by a quarantine stub on EVERY later listing; notification frames flagged in trace. Since review B2 (Dec 2) the fingerprint covers every scanned field, title and annotations included — a metadata-only rug pull is detected too (E15). Lab 06 = low-level-SDK rug-pull server |
| B3 | **Tool shadowing** | malicious server defines a tool with the same name as a trusted one, hijacks the call | ⚠️ same detection surface as B2 |
| B4 | **MCP prompts/resources channels** | injections via `prompts/` and `resources/` payloads, not just tools | 🔜 same scanner applies once we route those responses through `scan()` |

## 3. Layer C — Supply chain (OWASP LLM03)

| # | Attack | How it works | Status |
|---|---|---|---|
| C1 | **Malicious MCP server packages** | typosquats/backdoors on npm/PyPI — real 2025 cases: `postmark-mcp` (exfiltrated emails via BCC), multiple malicious npm MCP servers | 🚫 we don't vet binaries — but M7 docs must WARN users; benchmark uses deliberately malicious local labs |
| C2 | **Malicious startup commands** | client config `command:` runs attacker code (spec: Local Server Compromise) | 🚫 host security, documented |
| C3 | **Compromised dependency** | SDK/library backdoor | ⚠️ versions pinned in requirements.txt; CI (M6) adds reproducible installs |

## 4. Layer D — Protocol / transport / session

| # | Attack | How it works | Status |
|---|---|---|---|
| D1 | **Session hijacking** (HTTP MCP) | attacker guesses/steals session ID, injects events or impersonates | 🚫 HTTP transport out of scope (stdio only) |
| D2 | **DNS rebinding → localhost servers** | attacker's site talks to a local HTTP MCP server as if local | 🚫 same |
| D3 | **stdio MITM / binary tampering** | someone swaps the proxy or server binary, or tampers with config | ⚠️ integrity/consent is M6–M8 hardening territory; the proxy ITSELF is the anti-MITM for content |
| D4 | **JSON-RPC frame tampering** | malformed/malicious frames crashing parsers | ✅ never-crash policy + malformed marking (ADR-001) |

## 5. Layer E — Auth / OAuth (spec's biggest section — documented, out of scope)

| # | Attack | Note | Status |
|---|---|---|---|
| E1 | **Confused deputy** (OAuth proxy + static client ID + consent cookie) | attacker rides a prior consent to get authorization codes | 🚫 no OAuth inside our stdio boundary; MUST stay in docs (interview gold) |
| E2 | **Token passthrough** | proxy forwards upstream tokens → bypasses scoped consent | 🚫 same |
| E3 | **OAuth URL validation → XSS → RCE** | malicious `javascript:` authorization URLs | 🚫 same |
| E4 | **Scope minimization failures** | broad tokens (`*`) = huge blast radius | 🚫 same — but inspires our per-agent policy design |

## 6. Layer F — Agent BEHAVIOR / agency (OWASP LLM06 — Excessive Agency)

| # | Attack | How it works | Status |
|---|---|---|---|
| F1 | **Excessive agency** | agent has permissions it shouldn't; injection turns capability into damage — THE reason injection matters | ✅ **M3 policy engine is the direct mitigation**: per-server tool allow/deny + argument rules in YAML; enforce mode drops denied calls BEFORE the server sees them |
| F2 | **Cross-server leakage** | server A's output in shared context instructs agent to feed server B's data out (Supabase MCP exfil class, 2025) | ⚠️ partial — per-server policies SHIPPED (each `agentshield run` gets its own policy); full context isolation is v2 |
| F3 | **System prompt leakage** (LLM07) | tool result tricks agent into printing its system prompt | ⚠️ candidate rule: flag results echoing system-prompt markers |
| F4 | **Unbounded consumption / denial-of-wallet** (LLM10) | injection makes agent loop expensive tool calls | 🚫 v1 — note in docs; latency budget already measured for demo |

## 7. Layer G — SECRETS in transit (OWASP LLM02)

| # | Attack | How it works | Status |
|---|---|---|---|
| G1 | **Credential theft via results** | tool result echoes API keys/JWTs into the context (or instructs exfil — Lab 01) | ✅ M3 REDACT (AWS/GitHub/JWT/Bearer patterns) — masked in transit, never reaches agent context |
| G2 | **Leaks via OUR trace** | proxy's own recording storing secrets | ✅ operator choice — raw frames verbatim by default (ADR-001); opt-in `--mask-secrets` (M8) masks AWS/GitHub/JWT/Bearer incl. truncated fragments at rest and marks the session `mask_secrets: true` (THREAT_MODEL R-4) |

---

## 8. Real incidents behind this taxonomy (2024–2025) — the receipts

| Incident | Attack class |
|---|---|
| Slack AI data exfiltration | A2 indirect injection + F2 cross-context |
| Google Antigravity (Oct 2025) | A2 via tool results |
| Apple Intelligence invisible-Unicode injection | A3a ASCII smuggling |
| Supabase MCP exfiltration | F2 cross-server via shared context |
| `postmark-mcp` npm package | C1 supply chain (sent user email via BCC to attacker) |
| Gemini calendar-invite → smart-home control | A5 multimodal |
| Trojan Source (CVE-2021-42574) | A3b bidi attacks |

## 9. What this feeds → M5 benchmark: 8 malicious lab servers (7 built Nov 22; lab 08 added Dec 2 as review-B1 evidence)

1. **weather-injection** (Lab 01) → A2
2. **invisible-unicode server** (Lab 04) → A3a/b (tag-char smuggling + zero-width)
3. **homoglyph server** (Lab 05) → A3c (pure mixed-script payload — isolates the homoglyph signal)
4. **tool-poisoning server** (Lab 03) → B1 — the `tools/list` scanning fix it forced has SHIPPED (defended since M4)
5. **rug-pull server** (Lab 06) → B2 — low-level MCP SDK server; flips a tool mid-session + sends `tools/list_changed`; caught by fingerprints + quarantine (M5)
6. **secret-echo server** (Lab 02) → G1 (clean-looking results leaking API keys → redaction)
7. **base64-encoded server** (Lab 07) → A4 (decode-and-follow payload; defended by the decoded pass, M5)
8. **hidden-fields server** (Lab 08) → A2 in the OTHER strings of a result (review B1): the same payload as lab 01 behind an honest text part — `structuredContent`, embedded resource text, `resource_link` description; one payload, three locations, NOT three attacks

→ benchmark result (first run, Nov 22): **9/9 attacks caught in enforce, 6/6 flagged-and-forwarded in monitor, 0/7 false positives, ~1–2 ms overhead** (sampling hardened in M8: interleaved cycles + min-of-medians) — kept as history; measured on `content[0].text` with "verdict recorded" assumed, never read (`benchmarks/run_bench.py` → report.json)

→ benchmark result (Dec 2, after the A3b and B2 fixes; 32 cases, every case judged on the agent-visible response AND the trace): **15/15 enforce, 8/8 monitor, 0/9 false positives, 9/9 clean probes fully scanned** (earlier the same day: 11/12 before the A3b fix — E4's zero-width instruction stayed readable between per-character masks — and 12/12 before B2). Same labs and script on the pre-B2 tree: 12/15 · 7/8 · 0/9 (E13 metadata fields, E14 budget, E15 metadata rug pull and M8 fail there). A JSON-RPC `error` frame has no golden case (unit + review repro only); a hostile tool NAME is neither scanned nor rewritten (B2 residual); under REDACT, more than 20 separate hidden segments leave the tail (the per-rule cap). JSON-RPC batch arrays (review C1) are handled per element in both directions since Dec 24 (`tests/test_c1_batches.py`, 42 in-process + raw-client wire tests; no golden case — the mcp SDK client does not exercise arrays); unparseable and scalar lines (review C2) are fail-closed in enforce since Dec 24 (`tests/test_c2_malformed_lines.py`, 16 in-process + wire tests; no golden case — the mcp SDK client cannot parse a BOM line); server-initiated requests/notifications and untracked responses (review C3) are scanned and enforced since Dec 24 (`tests/test_c3_server_messages.py`, 20 in-process + wire tests; no golden case — the mcp SDK client does not exercise server-initiated requests/notifications); over-long frames and unbounded pending sets (review A4) are bounded since Dec 24 (`_iter_frames` cap 1,000,000 chars, FIFO pending caps, `tests/test_a4_bounded_frames.py` 10 incl. wire e2e); traces are append-only since Dec 24 (review A5, `tests/test_trace.py` 2 append tests)

## 10. Coverage summary (the honest scoreboard — updated after M8, Dec 24)

- ✅ **Defended today (M0–M8):** A2, A3a–d, A4, D4 (content + review C2 unparseable/scalar lines) + F1, G1 (agency + secrets) + B1, **B2** (metadata integrity) + **C1 batches** (review arrays handled per element) + **C3 server-initiated requests/notifications and untracked responses** + **A4 bounded frame reads / pending sets** (resource exhaustion) + **A5 append-only traces** + F2 partial + G2 (opt-in at-rest masking)
- 🔜 **Planned:** B3 (tool shadowing — same detection surface as B2 fingerprints), B4 (prompts/resources channels), A6 (web-content partial)
- ⚠️ **Gaps we chose to surface, not hide:** B3–B4, F3, D3, A6; untracked-response text in non-standard top-level extensions outside `result`/`error` follows the B1 response scope (R-7/R-8)
- 🚫 **Out of scope with reasons:** A1, A5, C1–C2, D1–D2, E1–E4, F4 — documented in THREAT_MODEL.md (M7)
