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

## Day 3 — Dec 1 (external review preserved · A1 fixed)
- Built: preserved the 2026-11-27 external review + repro script (`d60b664`); recorded
  the Dec 1 decisions in the docs — Dec 13 aspirational, trace CLI → v0.2, publish
  later (`a4a361a`); fixed review finding A1: the server→agent pump now ends in
  `finally: _shutdown()`, with a regression test and end-to-end evidence (`9c1e3f5`).
- Learned (own words): "When the server-to-agent pump dies, the proxy now shuts down
  the session instead of leaving the agent waiting indefinitely. The agent host
  observes the server connection closing and can report or restart the failed session.
  Although the response is still lost, a visible failure is better than an indefinite
  hang because the failure is detectable and recoverable."
- Confused me:
- Interview answer I can now give: (the paragraph above already works as one — say it
  in your own words once out loud before relying on it)
- Tomorrow: A2 (a server can send an `id` that is a list → crash), then A3; A1b
  (record the frame that trips a pump) queued after A2/A3.
