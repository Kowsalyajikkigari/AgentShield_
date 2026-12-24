# ADR-001: Proxy interposition — hybrid line-forwarding with a semantic layer

**Status:** Proposed (evidence collected Day 2, 2026-11-13) — accept when M1 merges
**Deciders:** Kowsalya (owner) + pi (reviewer)

## Context

AgentShield must sit between an MCP client (Claude Desktop / our test client) and a
downstream MCP server over **stdio**. Three interposition options were considered:

| | Option A — raw pipe | Option B — full SDK re-host | Option C — hybrid |
|---|---|---|---|
| Mechanism | Forward every newline-delimited JSON line untouched; parse only what we must mutate | Proxy terminates both ends with the `mcp` SDK (server-side + client-side sessions); re-emit every message | Line-level forwarding as the base; a **semantic layer** that fully understands only `initialize`, `tools/list`, `tools/call` + their responses |
| Fidelity | Perfect for unknown methods/fields | Risk: drops/alters unknown methods, `_meta` extensions, future spec changes | Perfect for everything outside the semantic layer |
| Effort | Low, but mutation + correlation hand-rolled | Medium, but two full sessions to keep in sync | Medium |
| Security engine access | Must extract structure ourselves | Full typed objects | Typed objects for the 3 methods we police |

## Evidence (frame probe on mcp 1.29.0 + fastmcp 3.4.7, 2026-11-13)

Captured in `labs/01_weather_injection/frame_probe.py` (9 frames, full session):

1. **Framing**: one JSON-RPC document per newline
   (`mcp/client/stdio/__init__.py`: `lines = (buffer + chunk).split("\n")`).
2. **Roles**: client sends all requests; server sends responses/notifications only.
   → the proxy is *server* upstream (to the agent) and *client* downstream (to tools).
3. **Correlation**: request `id` ↔ response `id` (ints here; JSON-RPC also allows
   strings — never assume ints). Notifications carry **no** `id`.
4. **`initialize` response carries `protocolVersion` + `capabilities`** — must be
   relayed faithfully, including capabilities we don't understand
   (observed: `experimental`, `extensions`, `logging`, `prompts`, `resources`, `tools`).
5. **Server extension fields exist in the wild**: `_meta.fastmcp.*`, `x-fastmcp-wrap-result`
   — unknown fields must pass through **unchanged** (kills pure Option B).
6. **Tool result text appears in ≥2 places**: `content[].text` AND
   `structuredContent.result`. Detection/redaction must scan **all** text-bearing
   fields or the attack slips through the unscanned copy.
7. **stdout is the protocol channel**; servers log to **stderr** (FastMCP banner).
   The proxy MUST NOT write anything but protocol lines to its own stdout.
8. **Stream-wrapping subtlety** (bug hit on Day 2): the SDK uses the streams as async
   context managers AND iterates them (`async with stream:` / `async for msg in stream:`).
   Wrappers must implement `__aenter__/__aexit__/__aiter__/__anext__` explicitly —
   `__getattr__` delegation cannot intercept dunders.

## Decision

**Option C — hybrid.** A line-based forwarding core owns framing, correlation, and
pass-through of everything unknown. A semantic layer parses only:
`initialize` (+response), `tools/list` (+response), `tools/call` (+response) —
the exact surface our security engines (detection → policy → redaction) need.
The security engine never touches transport code.

## Consequences

**Positive:** protocol fidelity for unknown/future methods and `_meta` extensions;
security engine isolated behind typed interfaces; unknown transports can later
reuse the semantic layer.

**Negative / obligations we accept:**
- We own ID correlation (request→response map, notification pass-through).
- Malformed line handling is ours: default behavior = log to stderr + drop line
  (protocol requires valid JSON per line); never crash the proxy (M1-AC4).
- JSON-RPC batching is not used by MCP (one message per line) — rejected from scope.
- Mode flag from day one: `passthrough | monitor | enforce` (industry
  monitor-before-enforce practice; measured FP before blocking).

**Fail-mode policy (initial):** invalid policy at startup → refuse to start
(fail-closed). Detector crash mid-message → pass frame through + mark trace
(fail-open, logged). Revisit both in ADR-003 review.

**Later amendments (2026-12, documented in `docs/THREAT_MODEL.md`):** malformed and
over-long frames are fail-closed in enforce since review C2 and A4 (withheld and answered
with a JSON-RPC error; monitor and passthrough still stream bytes untouched). The trace
keeps original bytes except for an over-long frame (review A4), where it keeps a declared
bounded prefix (`raw_truncated: true`, `raw_chars`), and the trace is append-only since
review A5.

## References

- Probe capture: this repo, `labs/01_weather_injection/frame_probe.py`
- Installed SDK inspected: `mcp` 1.29.0, `fastmcp` 3.4.7
- Google eng-practices review standard (process): approved-when-improving
