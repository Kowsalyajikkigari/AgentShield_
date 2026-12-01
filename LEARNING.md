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
