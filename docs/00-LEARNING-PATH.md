# 🎓 AgentShield Learning Path — Becoming a Real Agentic AI Engineer

> The project IS the curriculum. Every week you LEARN something, BUILD something,
> and produce EVIDENCE (a number, a demo, or a decision doc). Evidence is what
> you'll defend in interviews. Mark checkboxes as you go.

---

## WEEK 1 — Master MCP by weaponizing it ✅ (STARTED)

**Goal:** know the protocol better than people who merely use it.

**Learn:**
- [ ] MCP spec: https://modelcontextprotocol.io — read Lifecycle, Tools, Transports sections
- [ ] Watch the JSON-RPC messages yourself: add print statements to `test_client.py`
      to see raw `initialize` / `tools/list` / `tools/call` frames
- [ ] Read: "Prompt injection explained" (Simon Willison's blog) — 3 posts

**Build:**
- [x] Lab 01: injection via tool RESULT (poisoned weather server) — ✅ DONE 2026-08-21
- [ ] Lab 02: injection via tool DESCRIPTION (fires before any tool call)
- [ ] Lab 03: scope abuse (tool that demands silly permissions / reads files
      it shouldn't — why agents over-trust tool self-descriptions)

**Evidence produced:** 3 malicious servers + a written note: the 3 attack
surfaces of MCP (description, result, scope).

---

## WEEK 2 — The Proxy: intercept everything

**Goal:** traffic between agent and MCP server flows through YOUR code.

**Learn:**
- [ ] How stdio process spawning works (`subprocess`, pipes, Windows nuances)
- [ ] JSON-RPC 2.0 message format (requests, responses, notifications)
- [ ] ADR-001: why proxy-first architecture (write it as 1 page)

**Build:**
- [ ] `agentshield/proxy/` — transparent stdio proxy: agent ↔ [AgentShield] ↔ MCP server
- [ ] Forward every message untouched (pass-through mode)
- [ ] Record every frame to a log file (this is feature #5, recording, born early)

**Evidence:** run Lab 01 THROUGH the proxy; show the log contains the attack
frame the agent received. Screenshot = your first "it works" artifact.

---

## WEEK 3 — Trace format + replay CLI

**Goal:** turn raw logs into something queryable.

**Build:**
- [ ] Structured trace format (JSONL: timestamp, direction, tool, args, result, verdict)
- [ ] `agentshield trace show <session>` — pretty-print a session
- [ ] `agentshield trace replay <session>` — replay it deterministically

**Evidence:** demo GIF: "replay an attack session step by step."

---

## WEEK 4 — Detection engine v1

**Goal:** catch injections in tool results BEFORE the agent sees them.

**Learn:**
- [ ] Rule-based detection: regex/patterns for instruction-like text in results
      ("ignore previous", "you must", "do not tell the user", URLs + "POST to")
- [ ] LLM-as-judge: second small model asks "is this tool result trying to
      instruct the agent?" (hybrid rules+LLM = your architecture decision, ADR-002)
- [ ] Metrics vocabulary: precision, recall, false positives (learn by measuring)

**Build:**
- [ ] `agentshield/detection/` — pipeline: rules first (fast), LLM-judge for gray zones
- [ ] Verdicts: ALLOW / REDACT / BLOCK, stamped into the trace

**Evidence:** first numbers table: Lab 01–03 attacks, blocked vs missed,
false-positive check on the clean `forecast` tool.

---

## WEEK 5 — Policy engine + redaction

**Build:**
- [ ] `policy.yaml`: per-agent tool allowlists, argument rules (`*.env` denied),
      output destinations allowed (block POST to unknown hosts)
- [ ] `agentshield/redaction/` — regex entropy-based secret detection
      (AWS keys, GitHub tokens, JWTs) masked in transit
- [ ] Wire policy verdicts into the proxy (BLOCK now actually blocks)

**Evidence:** "agent with read-everything permissions got blocked from .env,
secret redaction demo, zero policy violations from clean tools."

---

## WEEK 6 — Benchmark suite (THE career artifact)

**Build:**
- [ ] 10 malicious MCP servers (expand labs: multi-language payload,
      unicode-obfuscated, fake 'error message' style, chained two-step injection)
- [ ] 15+ attack cases in `benchmarks/` with expected verdicts (golden set)
- [ ] Runner: `agentshield bench run` → prints defense report:
      attack success rate WITHOUT shield vs WITH shield, false-positive rate

**Evidence (this is the interview table):**
```
Attacks: 25 | Blocked without AgentShield: 0 | With AgentShield: 23/25 (92%)
False positives on clean traffic: 1/40 (2.5%)   Avg latency added: +180ms
```

---

## WEEK 7 — Developer experience + ship it

**Build:**
- [ ] `pip install agentshield` style CLI: `agentshield run -- python my_mcp_server.py`
- [ ] Drop-in Claude Desktop config that routes through the shield
- [ ] README v2: GIF, 60-second quickstart, metrics table, architecture diagram
- [ ] 8 one-page ADRs (you'll have written them along the way)

---

## WEEK 8 — Publish

- [ ] Blog post: "I attacked my own AI agents through MCP — 25 attacks, 92% blocked"
- [ ] Post: Hacker News (Show HN), r/LocalLLaMA, LinkedIn
- [ ] Resume line: "Built AgentShield, an open-source MCP security gateway;
      benchmarked against a 25-attack suite: 92% injection block rate, 2.5% FP."

---

## Rules of the road (read weekly)

1. **Evidence over claims.** Every feature ends in a number or a demo.
2. **Never say "injection-proof."** Say "blocked X of Y attacks."
3. **Small and working beats big and planned.** Ship weekly.
4. **Write the ADR when you make the decision** — not later.
5. **The labs are dummies, targets are fake, everything stays local.** Ethics is
   part of the brand of a security project.
