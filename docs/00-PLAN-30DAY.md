# 🎯 AgentShield — 30-Day Plan (2 hrs/day)

> START: Aug 25 (Day 1). Original idea Aug 21. Budget: ~2 hrs/day × 30 days.
> The old 8-week version is in `00-LEARNING-PATH.md` (reference only).
>
> **RE-BASELINE 2026-11-13:** dates moved — the authoritative schedule is now
> `docs/ROADMAP.md` (**demo Nov 30, production January 2027 — re-baselined Dec 1**).
> Scope decisions below
> remain valid.

---

## THE CONTRACT (read before every session)

1. Pi builds fast; I stay in the loop: understand → review → change one thing
   myself → explain it back. Agent-assisted is fine, ignorance is not.
2. Stuck > 30 min → ask for a HINT, not the answer.
3. Every session ends with: a LEARNING.md entry + a git commit (even tiny).
4. Weekly 15-min mock interview with Pi (comprehension gate). No notes.
5. Evidence over claims. Never say "injection-proof."

**Daily 2-hr template:** 25 min LEARN → 85 min BUILD → 10 min LOG + commit.

---

## SCOPE CUTS (to fit 60 hours)

| Original | Now | Why |
|---|---|---|
| LLM-as-judge detection | Stretch goal (rules-only v1) | No API budget; rules get the numbers |
| 10 malicious servers | 7 | Enough for ~18 golden cases |
| 25 attack cases | ~18 cases | Same story, half the work |
| 8 ADRs | 4 ADRs (proxy, trace, detection, policy) | Quality > count |
| stdio + HTTP transports | stdio only | HTTP is post-Day-30 stretch |

---

## PHASE 0 — Foundations (Day 1)

- [ ] **Day 1 (Aug 25):** Full project understanding (what/why/gain — done ✓),
      run Lab 01, see the attack land, read MCP spec Lifecycle + Tools +
      Transports. Fill LEARNING.md Day 1.

## PHASE 1 — MCP mastery + the proxy (Days 2–7)

- [ ] **Day 2:** Lab 01 deep-dive: wrap streams to print raw JSON-RPC frames
      (mini-proxy in disguise). Understand every field of initialize /
      tools/list / tools/call.
- [ ] **Day 3:** Lab 02 — payload in tool *description* (fires at tools/list).
- [ ] **Day 4:** Lab 03 — scope abuse. Write "3 attack surfaces of MCP" note.
- [ ] **Day 5:** Learn subprocess/pipes/JSON-RPC 2.0. **ADR-001: proxy-first.**
- [ ] **Day 6:** Proxy v0 — spawn real server as subprocess, forward untouched.
      Lab 01 runs through it.
- [ ] **Day 7:** Proxy v1 — parse frames, log direction + type. Labs 01–03
      through it. **EVIDENCE: proxy log containing the attack frame.**
      Mock interview #1 (MCP + proxy).

## PHASE 2 — Trace + detection (Days 8–14)

- [ ] **Day 8:** JSONL trace format. Recorder wired into proxy.
- [ ] **Day 9:** `agentshield trace show` CLI.
- [ ] **Day 10:** `trace replay` + GIF. **ADR-002: trace format.**
- [ ] **Day 11:** Detection rules as data (patterns from labs 01–03).
- [ ] **Day 12:** Detection engine → ALLOW / REDACT / BLOCK, stamped in trace.
- [ ] **Day 13:** Wire into proxy. Labs blocked, forecast clean.
      **First metrics table.**
- [ ] **Day 14:** False-positive pass on clean corpus. **ADR-003: rules-first.**
      Mock interview #2 (detection + metrics).

## PHASE 3 — Policy + redaction + attack suite (Days 15–21)

- [ ] **Day 15:** policy.yaml schema + loader (tool allowlists, arg deny
      rules, output host allowlist).
- [ ] **Day 16:** Enforce in proxy. BLOCK actually blocks. Tests.
- [ ] **Day 17:** Redaction: AWS/GitHub/JWT regex + entropy check.
- [ ] **Day 18:** Labs 04–05: unicode obfuscation; fake error-message style.
- [ ] **Day 19:** Labs 06–07: chained two-step; invisible markdown payload.
- [ ] **Day 20:** Golden set: ~18 cases with expected verdicts.
- [ ] **Day 21:** `agentshield bench run` v0: with vs without shield.
      Mock interview #3 (policy + security).

## PHASE 4 — Benchmark + ship + publish (Days 22–30)

- [ ] **Day 22:** Bench polish: latency, FP rate, report table —
      **THE career artifact.** **ADR-004: policy model.**
- [ ] **Day 23:** Package: pyproject.toml, `pip install -e .`,
      `agentshield run -- python server.py`.
- [ ] **Day 24:** Claude Desktop drop-in config + README v2 + GIFs.
      Fix old C:/ paths.
- [ ] **Day 25:** Tests green, demo GIFs, checkboxes honest.
- [ ] **Day 26:** Blog post draft: "I attacked my own AI agents through MCP."
- [ ] **Day 27:** Publish: blog, Show HN, r/LocalLLaMA, LinkedIn.
- [ ] **Day 28:** Final mock interview (full project defense) + resume line.
- [ ] **Day 29–30:** Buffer for overruns. If none: stretch goal (LLM-judge).

**STRETCH (post-Day 30):** LLM-as-judge · HTTP transport · per-agent policies.

---

## Completed

- [x] Day 0 (Aug 21): repo, README, learning path, Lab 01 server + client
- [x] Day 1 (Aug 25): full project understanding (what/why/gain)
