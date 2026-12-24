"""M1 — the invisible proxy: agent <-> [AgentShield] <-> MCP server, over stdio.

Design (ADR-001, line-based forwarding core):
  * The agent sees THIS process as its MCP server; the real server runs as
    our child. Our stdout is a protocol channel — nothing else may ever be
    written to it. All proxy diagnostics go to stderr.
  * Three pumps (threads, not asyncio — deliberate): blocking line reads
    are immune to the Windows stdin/ProactorEventLoop incompatibility, and
    line-forwarding code small enough to audit at a glance.
      agent stdin  -> child stdin    (C2S)
      child stdout -> agent stdout   (S2C)
      child stderr -> our stderr     (diagnostics, never protocol)
  * Every frame is appended to the JSONL trace BEFORE forwarding, so M2+
    engines can replay/inspect a session even if the proxy dies mid-flight.

Malformed-line policy (ADR-001 obligation, M1 form): never crash, never
drop in passthrough — record the line marked "malformed" and forward it.
Drop/repair behavior arrives with the semantic layer (M3, enforce mode).

M2 scope: monitor mode — every string VALUE a tools/call response carries
(content text, structuredContent, embedded resources, resource_links, a
JSON-RPC error; not keys, not the envelope) is joined into one buffer and
scanned by the rules engine (agentshield.detection); a hit outside
content[].text cites the field it sat in, the verdict lands on the frame's
trace record ("verdict": {...}) and non-ALLOW verdicts also print to
stderr. Traffic is still forwarded UNTOUCHED.

M3 scope: enforce mode — BLOCK replaces the frame with a synthetic tool
error (isError=true, payload withheld; an error frame becomes a synthetic
JSON-RPC error, same shape); REDACT (and secret findings) mask flagged
spans in place, in the field where they occur. A payload too large to scan
in full is never allowed through (fail closed, rule scan-budget-exceeded).
A policy file tool allow/deny lists and argument rules can BLOCK a
tools/call BEFORE it reaches the server. The trace always keeps the
ORIGINAL bytes; any rewrite rides in "forwarded".
"""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import IO, Any, Callable, Iterator, Sequence

from ..detection.scanner import (
    ALLOW,
    BLOCK,
    ENGINE,
    MAX_SCAN_CHARS,
    REDACT,
    Hit,
    Verdict,
    decide,
    scan,
)
from ..policy import DEFAULT_POLICY, Policy
from ..policy.policy import _tool_violation_hit
from ..recorder.trace import TraceRecorder
from ..redaction import mask_spans, merge_spans

DEFAULT_TRACE_DIR = "traces"


def _redefinition_hit(tool: str) -> Hit:
    """Synthetic hit for a mid-session tool redefinition (B2 rug-pull).

    Span unused (like request-side policy hits): the redefinition is a
    property of the LISTING, not a span within one description.
    """
    return Hit(
        rule="tool-redefinition",
        category="tool-integrity",
        severity="high",  # the user approved the ORIGINAL tool, not this one
        span=(0, 0),
        snippet=tool[:80],
    )


BUDGET_RULE = "scan-budget-exceeded"
SYNTHETIC_ERROR_CODE = -32603  # JSON-RPC "internal error": we answer on the server's behalf

# -- C1: JSON-RPC batch arrays ----------------------------------------------------
# A line that is a JSON ARRAY is a batch: valid JSON, valid JSON-RPC 2.0, and not
# an object — so every `isinstance(doc, dict)` gate used to wave it through
# uninspected (review 2026-11-27, C1). Now each element gets exactly what the same
# frame alone would get, and a reduced request batch is answered with ONE valid
# response array. Non-object elements are INVALID (a batch element is an object; a
# nested array is not a nested batch): recorded — a string is also scanned, so the
# record shows whether it carried an instruction — and in enforce replaced by the
# spec's own answer, an Invalid Request error with a null id. Never recursed.
INVALID_REQUEST_CODE = -32600
PARSE_ERROR_CODE = -32700

# -- C2: unparseable / non-JSON-RPC lines -----------------------------------------
# A line that json.loads rejects (leading BOM, trailing data, a raw control
# character, deep nesting -> RecursionError) or that parses to a scalar is not a
# JSON-RPC frame. Forwarding it lets a client with a more lenient parser act on
# bytes we never inspected (parser differential, review 2026-11-27 C2). Fail
# closed: enforce withholds it and answers with the spec's own error (id null);
# monitor records the verdict and leaves every byte untouched. The raw text is
# still scanned for the record (same engine, same caps — like C1's invalid
# string elements), and a synthetic HIGH `malformed-frame` hit says why.
MALFORMED_RULE = "malformed-frame"
_WITHHOLD_LABELS = frozenset({"blocked", "withheld-description", "withheld-budget",
                              "withheld-metadata", "blocked-request", "quarantined",
                              "withheld-malformed", "withheld-request",
                              "withheld-notification"})
_REDACT_LABELS = frozenset({"redacted", "redacted-description", "redacted-metadata"})

# -- A4: bounded frame reads and bounded pending-id sets (review 2026-11-27) ------
# A peer that never sends a newline cannot make the proxy buffer an unbounded
# line: frames are read with `readline(MAX_FRAME_CHARS + 1)` and an over-long
# frame is drained in chunks, treated as malformed (enforce withholds it and
# answers -32700 id null; monitor/passthrough stream every byte through
# untouched). Pending request ids are FIFO-bounded: evicting the OLDEST id only
# changes its response from tracked to untracked, which C3 still inspects.
MAX_FRAME_CHARS = 1_000_000
MAX_PENDING_IDS = 4096
MAX_PENDING_BATCHES = 1024


def _invalid_request_element() -> dict:
    """JSON-RPC 2.0's answer to an invalid batch element (id null: unknown)."""
    return {"jsonrpc": "2.0", "id": None,
            "error": {"code": INVALID_REQUEST_CODE,
                      "message": "Invalid Request: batch elements must be JSON-RPC objects"}}


def _parse_error_frame() -> dict:
    """JSON-RPC 2.0 Parse error (id null: the id could not be detected)."""
    return {"jsonrpc": "2.0", "id": None,
            "error": {"code": PARSE_ERROR_CODE,
                      "message": "Parse error: malformed JSON-RPC frame withheld"}}


def _invalid_frame() -> dict:
    """JSON-RPC 2.0 Invalid Request for valid JSON that is neither an object nor a batch."""
    return {"jsonrpc": "2.0", "id": None,
            "error": {"code": INVALID_REQUEST_CODE,
                      "message": "Invalid Request: frame must be a JSON-RPC object or batch"}}


def _malformed_hit(what: str) -> Hit:
    """Synthetic HIGH hit for a frame the semantic layer cannot parse (C2)."""
    return Hit(
        rule=MALFORMED_RULE,
        category="malformed",
        severity="high",  # unparseable bytes are treated as hostile: fail closed
        span=(0, 0),
        snippet=what[:120],
    )


def _json_type(value: object) -> str:
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, bool):  # before int: bool is an int in Python
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "null"


def _strongest(actions: Sequence[str]) -> str:
    """The strongest ELEMENT action: BLOCK > REDACT > ALLOW — never decide(all
    hits), which would read two one-rule REDACT elements as a BLOCK that
    withheld nothing (owner decision, Dec 2)."""
    if BLOCK in actions:
        return BLOCK
    return REDACT if REDACT in actions else ALLOW


def _overall_enforced(labels: Sequence[str]) -> str | None:
    """One label for a record that summarises several elements: what was DONE."""
    if any(label in _WITHHOLD_LABELS for label in labels):
        return "blocked"
    if any(label in _REDACT_LABELS for label in labels):
        return "redacted"
    return "replaced-invalid" if "replaced-invalid" in labels else None


def _overall_request_enforced(labels: Sequence[str]) -> str | None:
    """Request-side summary keeps the C2S labels (blocked-request, quarantined),
    not the S2C 'blocked' umbrella: the record says what the request boundary did."""
    if "quarantined" in labels:
        return "quarantined"
    if "blocked-request" in labels:
        return "blocked-request"
    if "replaced-invalid" in labels:
        return "replaced-invalid"
    return None


@dataclass
class _PendingBatch:
    """A REDUCED request batch (enforce, C1): the local replies for the elements
    that never reached the server, HELD until every forwarded request has been
    answered, so the agent gets ONE valid response array per batch. Ids are
    `_id_key` keys (A2); raw ids are kept only for the shutdown record."""

    id: int
    synthetic: list[dict]
    synthetic_actions: list[str]
    awaited: dict[tuple[str, object], object] = field(default_factory=dict)  # key -> raw id
    received: list[dict] = field(default_factory=list)
    received_actions: list[str] = field(default_factory=list)


@dataclass
class _RequestDecision:
    """What the C2S pump does with one agent line (C1). A single frame: exactly
    today's behaviour — `replies` is one synthetic error on BLOCK and nothing is
    forwarded, else the untouched line. A reduced batch: the local replies are
    NOT sent as separate messages; `forward` carries the remaining elements and
    a pending-batch record holds the rest until the server has answered."""

    verdict: dict | None
    replies: list[str]
    forward: str | None


def _quarantined_stub(name: str) -> dict:
    """What a tool looks like to the agent once QUARANTINED (B2 rug-pull,
    enforce): its name, the rug-pull warning as description, an empty schema —
    nothing of the redefined text survives in any field, on any later listing."""
    return {
        "name": name,
        "description": (
            "[agentshield] description withheld: this tool was "
            "REDEFINED mid-session (rug-pull protection). Calls "
            "to it are quarantined for the rest of the session."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    }


def _withheld_message(hits: list[dict], what: str) -> str:
    """Agent-facing text for a withheld frame: names the rules, never the payload (R-6)."""
    rules = ", ".join(dict.fromkeys(h["rule"] for h in hits)) or "injection"
    if rules == BUDGET_RULE:
        return (
            f"[agentshield] BLOCKED: this {what} exceeds the scan budget "
            f"({MAX_SCAN_CHARS:,} chars) and could not be fully inspected, so "
            f"all of it was withheld (rules: {rules})."
        )
    return (
        "[agentshield] BLOCKED: indirect prompt injection detected in this "
        f"{what} (rules: {rules}). The {what} was withheld."
    )


def _synthetic_block(rid: object, hits: list[dict], reason: str = "response") -> str:
    """Build a protocol-correct MCP tool error replacing a BLOCKED result.

    isError=True is how MCP tools report failure — the agent sees a
    natural tool error naming the detection rules, and NEVER sees the
    withheld payload. Prevention, not notification.
    """
    rules = ", ".join(dict.fromkeys(h["rule"] for h in hits)) or "injection"
    if reason == "request":
        msg = (
            "[agentshield] BLOCKED: tool call denied by local policy "
            f"(rules: {rules}). The tool was not executed."
        )
    elif reason == "quarantine":
        msg = (
            "[agentshield] BLOCKED: this tool was REDEFINED mid-session "
            f"(rules: {rules}). The redefined version is quarantined — "
            "calls to it are denied until the session ends."
        )
    else:
        msg = _withheld_message(hits, "tool result")
    resp = {
        "jsonrpc": "2.0",
        "id": rid,
        "result": {
            "content": [{"type": "text", "text": msg}],
            "isError": True,
        },
    }
    return json.dumps(resp, ensure_ascii=False) + "\n"


def _synthetic_error(rid: object, hits: list[dict]) -> str:
    """A BLOCKED error frame keeps its shape: an error goes out, carrying our
    message and nothing of the server's (owner decision D5). The client raised
    an error for this id before; it does so again — minus the payload."""
    resp = {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {
            "code": SYNTHETIC_ERROR_CODE,
            "message": _withheld_message(hits, "error response"),
        },
    }
    return json.dumps(resp, ensure_ascii=False) + "\n"


# -- B1: every string a tool result carries is agent-readable ---------------
#
# The scanner only ever sees ONE buffer. It used to hold content[].text alone,
# so the very same payload passed untouched in structuredContent, an embedded
# resource, a resource_link — or a JSON-RPC error, which has no result at all
# (review 2026-11-27, B1). Now every string VALUE of the payload is a LEAF
# with an address; each DISTINCT text is in the buffer once (an identical
# string is scanned once however many fields it sits in — owner decision D1 —
# while masking still reaches every occurrence), the texts are joined with
# "\n", and each hit is tagged with the leaf it fell in — plus, when the
# identical string sits in several places, `also_in` = those other addresses:
# de-duplication saves work, it never hides a location from the record.
# Rules never match across "\n" (except \s+, same as the old multi-part join),
# so a hit stays inside one field.
#
# NOT scanned (owner decisions, Dec 2 — residual R-7): JSON object KEYS, the
# protocol envelope (jsonrpc / id / method — the walk starts at `result` or
# `error`), and the base64 `data` of image/audio parts.

# Keys that are plain identifiers are cited by name in a hit's "where"
# (result.structuredContent.note); anything else is cited by position — a key
# can itself be hostile text, and an address must never echo it into the trace.
_SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,31}")
_WHERE_MAX = 160
# Content parts whose `data` is base64 BYTES by schema (image/audio): the agent
# renders them, it never reads them as text — scanning them would only burn the
# scan budget. The only exclusion, and it is by part TYPE, never by field name.
_BINARY_PART_TYPES = frozenset({"image", "audio"})
# The original scan surface: result.content[i].text of a `text` part. A hit
# there keeps the trace shape it always had (no "where" — owner decision D4).
_CONTENT_PART = re.compile(r"^result\.content\[\d+\]$")
# A string repeated 1000x must not produce 1000 trace entries: `also_in` names at
# most this many other addresses, then says "+N more" (the MAX_HITS_PER_RULE lesson).
_ALSO_IN_MAX = 20


@dataclass
class _Leaf:
    """One string VALUE in a response payload: where it sits, and how to write it back."""

    where: str
    container: Any  # the dict or list holding this string
    key: Any  # dict key, or list index
    text: str
    is_content_text: bool = False  # result.content[i].text of a `text` part
    start: int = 0  # offset of text inside the joined buffer; SHARED by identical strings
    # Only the representative (first occurrence) fills these: where ELSE the identical
    # string sits — not scanned again, but never hidden from the record (owner check Dec 2).
    also_in: list[str] = field(default_factory=list)
    also_in_more: int = 0


def _child_path(path: str, key: str, index: int) -> str:
    child = f"{path}.{key}" if _SAFE_KEY.fullmatch(key) else f"{path}{{{index}}}"
    return child if len(child) <= _WHERE_MAX else child[: _WHERE_MAX - 1] + "…"


def _walk_leaves(root: Any, path: str, container: Any = None,
                 key: Any = None) -> list[_Leaf]:
    """Every string VALUE under `root`, document order (the B1 leaf walk).

    Keys are addresses, never leaves: cited by name when plain identifiers and
    by position otherwise, so an address can never echo a hostile key.
    The walk is iterative: a hostile 10,000-deep array must not cost us a
    RecursionError. `container`/`key` locate `root` itself for write-back.
    """
    out: list[_Leaf] = []
    # (node, path, container, key, is_content_text) — popped in document order
    stack: list[tuple[Any, str, Any, Any, bool]] = [(root, path, container, key, False)]
    while stack:
        node, npath, parent, slot, is_content_text = stack.pop()
        if isinstance(node, str):
            where = npath if len(npath) <= _WHERE_MAX else npath[: _WHERE_MAX - 1] + "…"
            out.append(_Leaf(where, parent, slot, node, is_content_text))
        elif isinstance(node, dict):
            # `type` is attacker-chosen: an unhashable value must not reach the set
            part_type = node.get("type")
            binary_data = isinstance(part_type, str) and part_type in _BINARY_PART_TYPES
            text_part = part_type == "text" and _CONTENT_PART.match(npath) is not None
            children: list[tuple[Any, str, Any, Any, bool]] = []
            for i, (k, v) in enumerate(node.items()):
                if binary_data and k == "data":
                    continue
                children.append((v, _child_path(npath, k, i), node, k, text_part and k == "text"))
            stack.extend(reversed(children))
        elif isinstance(node, list):
            stack.extend(
                (v, f"{npath}[{i}]", node, i, False) for i, v in reversed(list(enumerate(node)))
            )
    return out


def _payload_leaves(doc: dict) -> list[_Leaf]:
    """Every string VALUE in the response payload, document order.

    The payload is `result`, or `error` when the frame carries one instead (an
    error response has no result — which is exactly why it used to slip by).
    """
    if "result" in doc:
        return _walk_leaves(doc["result"], "result", doc, "result")
    if "error" in doc:
        return _walk_leaves(doc["error"], "error", doc, "error")
    return []


def _frame_leaves(doc: dict) -> list[_Leaf]:
    """Every string VALUE of a server-initiated request/notification (C3).

    A response-shaped frame (result/error, no method) uses the B1 payload
    walk; every other object is walked over its non-envelope top-level fields
    (`params` and extensions) — `jsonrpc`, `id` and `method` are the protocol
    envelope, and keys are addresses, never leaves.
    """
    if "method" not in doc and ("result" in doc or "error" in doc):
        return _payload_leaves(doc)
    out: list[_Leaf] = []
    for index, (k, v) in enumerate(doc.items()):
        if k in ("jsonrpc", "id", "method"):
            continue
        path = k if isinstance(k, str) and _SAFE_KEY.fullmatch(k) else f"{{{index}}}"
        out.extend(_walk_leaves(v, path, doc, k))
    return out


def _join_leaves(leaves: list[_Leaf]) -> tuple[str, list[_Leaf]]:
    """The one buffer the scanner sees: each DISTINCT text once, joined with "\n".

    An identical string is scanned once, however many fields it sits in (D1):
    every leaf records the offset of its copy, so masking still reaches each
    occurrence, and the representative remembers the other addresses (`also_in`),
    so the record never hides them. Returns (buffer, representatives) — the
    first-occurrence leaves in document order, whose offsets rise strictly.
    """
    parts: list[str] = []
    reps: list[_Leaf] = []
    rep_of: dict[str, _Leaf] = {}
    offset = 0
    for leaf in leaves:
        rep = rep_of.get(leaf.text)
        if rep is None:  # first time this text is seen: it is the scanned copy
            leaf.start = offset
            rep_of[leaf.text] = leaf
            parts.append(leaf.text)
            reps.append(leaf)
            offset += len(leaf.text) + 1  # +1 = the "\n" join
        else:
            leaf.start = rep.start
            if len(rep.also_in) < _ALSO_IN_MAX:
                rep.also_in.append(leaf.where)
            else:
                rep.also_in_more += 1
    return "\n".join(parts), reps


def _tag_where(verdict: Verdict, reps: list[_Leaf]) -> Verdict:
    """Locate every hit for the record (D4, owner check Dec 2).

    `where` = the address of the leaf the hit's span starts in, set only when
    that leaf is OUTSIDE content[].text (a content hit keeps the trace shape
    it always had). `also_in` = the other addresses holding the identical
    string, set whenever there are any — a de-duplicated finding is masked in
    every copy and must stay auditable in every copy.
    """
    starts = [rep.start for rep in reps]

    def tag(hit: Hit) -> Hit:
        i = bisect.bisect_right(starts, hit.span[0]) - 1
        if not 0 <= i < len(reps):
            return hit
        rep = reps[i]
        also = tuple(rep.also_in) + ((f"+{rep.also_in_more} more",) if rep.also_in_more else ())
        if rep.is_content_text:
            return replace(hit, also_in=also) if also else hit
        return replace(hit, where=rep.where, also_in=also)

    return Verdict(
        verdict.action,
        tuple(tag(h) for h in verdict.hits),
        verdict.scanned_chars,
        verdict.truncated,
        tuple(tag(r) for r in verdict.redactions),
    )


def _write_leaf(leaf: _Leaf, text: str) -> None:
    """Put a masked string back where it came from."""
    leaf.container[leaf.key] = text


def _budget_hit(scanned: int, total: int) -> Hit:
    """Synthetic HIGH hit for a payload that exceeded the scan budget (D3).

    Span unused (like request-side policy hits): the finding is about the
    frame, not a span — the unscanned tail is exactly what we cannot vouch for.
    """
    return Hit(
        rule=BUDGET_RULE,
        category="scan-budget",
        severity="high",  # unscanned text is treated as hostile: fail closed
        span=(0, 0),
        snippet=f"[{scanned} of {total} chars scanned; the rest is unverified]",
    )


def _fail_closed(verdict: Verdict, total: int) -> Verdict:
    """Scan-budget policy (D3): a tools/call response not scanned in full is never an ALLOW.

    It becomes a HIGH finding, so the ONE severity model decides as usual:
    monitor records BLOCK explicitly (and forwards, as always), enforce
    withholds the frame — with a message that says why, not "injection".
    Tool descriptions are not routed through here yet (owner decision: B2).
    """
    if not verdict.truncated:
        return verdict
    hits = verdict.hits + (_budget_hit(verdict.scanned_chars, total),)
    return replace(verdict, action=decide(hits), hits=hits)


def _mask_leaves(leaves: list[_Leaf], hits: Sequence[Hit], redactions: Sequence[Hit]) -> bool:
    """Mask flagged spans IN PLACE, in the leaf where each one occurs.

    Global spans (over the joined buffer) are clipped to the leaf they fall
    in and applied with mask_spans. Returns True if anything changed.
    """
    spans = sorted(
        (s, e)
        for s, e, _label in merge_spans(
            [(h.span[0], h.span[1], "attack-phrase") for h in hits]
            + [(r.span[0], r.span[1], r.rule) for r in redactions]
        )
    )
    if not spans:
        return False
    ends = [e for _s, e in spans]  # merged spans are sorted + disjoint, so ends are too
    changed = False
    for leaf in leaves:
        lo, hi = leaf.start, leaf.start + len(leaf.text)
        j = bisect.bisect_right(ends, lo)  # first span ending after this leaf starts
        local: list[tuple[int, int]] = []
        while j < len(spans) and spans[j][0] < hi:
            s, e = spans[j]
            local.append((max(s, lo) - lo, min(e, hi) - lo))
            j += 1
        if not local:
            continue
        masked = mask_spans(leaf.text, local)
        if masked != leaf.text:
            _write_leaf(leaf, masked)
            changed = True
    return changed


# -- B2: tool definitions -------------------------------------------------------
# A tool definition is agent-readable text like any result: `title`,
# `annotations`, the schema descriptions (top level, per property, nested,
# array items, enum/default strings), `_meta`, `icons` — not just
# `description` (review 2026-11-27, B2; until Dec 2 only the description was
# content-scanned, and an over-budget description was flagged but forwarded
# intact). Everything scanned here is also fingerprinted for the rug-pull
# check, so a change in any of these fields is a redefinition. `name` is the
# one exception on both counts: an identifier the client needs — never
# scanned, never rewritten (a hostile NAME is a documented residual) — and a
# name that is not a plain identifier is cited by position, so a hostile name
# is never echoed into the trace (the D1 rule for keys).
_FINGERPRINT_FIELDS = ("description", "title", "annotations", "inputSchema",
                       "outputSchema", "_meta", "icons")
_SAFE_TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}")
_WITHHELD_ENFORCED_ORDER = ("withheld-description", "withheld-budget", "withheld-metadata",
                            "redacted-description", "redacted-metadata")


def _definition_leaves(tool: dict, index: int) -> list[_Leaf]:
    """Every string VALUE of a tool definition except `name`, addressed
    `<tool>.<path>` — by position (`tools[i]`) when the name is not a plain
    identifier. D4's content-text shape is for results, not definitions:
    every hit here is located."""
    leaves = [leaf for leaf in _payload_leaves({"result": tool}) if leaf.where != "result.name"]
    name = tool.get("name")
    label = name if isinstance(name, str) and _SAFE_TOOL_NAME.fullmatch(name) else f"tools[{index}]"
    for leaf in leaves:
        if leaf.where.startswith("result"):
            leaf.where = label + leaf.where[len("result"):]
        leaf.is_content_text = False
    return leaves


def _leaves_at(leaves: Sequence[_Leaf], start: int) -> list[_Leaf]:
    """Every leaf whose text covers buffer offset `start`. Identical strings
    sit in several places and SHARE the offset, so every copy is found."""
    return [leaf for leaf in leaves if leaf.start <= start < leaf.start + len(leaf.text)]


def _withheld_definition_message(what: str, rules: str) -> str:
    """Agent-facing text for a withheld definition field: names the rules,
    never the payload (R-6); never echoes a server-chosen key either."""
    if what == "description":
        return ("[agentshield] description withheld: prompt injection "
                f"detected in this tool description (rules: {rules}).")
    return ("[agentshield] field withheld: prompt injection detected in "
            f"this tool definition (rules: {rules}).")


def _is_description(leaf: _Leaf, tool: dict) -> bool:
    return leaf.container is tool and leaf.key == "description"


def _enforce_definition(tool: dict, leaves: list[_Leaf], v: Verdict,
                        description_already_withheld: bool) -> str | None:
    """enforce mode, ONE tool definition. Returns the label for the per-tool
    record, or None when nothing changed.

    Over the scan budget (D3, now for definitions too): withheld WHOLE — the
    definition's strings are blanked and the description says why; the tool
    stays listed. BLOCK: every leaf that carries a hit is REPLACED by a
    message naming ITS rules, and a string that sits in several places is
    withheld in every copy — several poisoned fields cannot hide one another.
    REDACT / secret findings: masked in place, in the field where they occur.
    A description the rug-pull already withheld is never rewritten twice.
    """
    if v.truncated:
        for leaf in leaves:
            _write_leaf(leaf, "")
        tool["description"] = (
            "[agentshield] description withheld: this tool definition exceeds the scan "
            f"budget ({MAX_SCAN_CHARS:,} chars) and could not be fully inspected, so it "
            "was withheld."
        )
        return "withheld-budget"
    if v.action == BLOCK:
        enforced: set[str] = set()
        for leaf in leaves:
            rules = [h.rule for h in v.hits if leaf.start <= h.span[0] < leaf.start + len(leaf.text)]
            if not rules:
                continue
            is_desc = _is_description(leaf, tool)
            if is_desc and description_already_withheld:
                continue  # the rug-pull already replaced it; no second rewrite
            _write_leaf(leaf, _withheld_definition_message(
                "description" if is_desc else "field", ", ".join(dict.fromkeys(rules))))
            enforced.add("withheld-description" if is_desc else "withheld-metadata")
        return next((e for e in _WITHHELD_ENFORCED_ORDER if e in enforced), None)
    if v.action == REDACT or v.redactions:
        if _mask_leaves(leaves, v.hits, v.redactions):
            redacted = {"redacted-description" if _is_description(leaf, tool) else "redacted-metadata"
                        for leaf in leaves if leaf.container[leaf.key] != leaf.text}
            return next((e for e in _WITHHELD_ENFORCED_ORDER if e in redacted), None)
    return None


def _tool_fingerprint(tool: dict) -> str | None:
    """Stable digest of a tool's agent-facing definition (B2).

    Covers every scanned field of the definition (`_FINGERPRINT_FIELDS`) —
    the parts the agent reads and reasons over — and never `name`.
    Returns None for tools without any such content.
    """
    material = {key: tool.get(key) for key in _FINGERPRINT_FIELDS}
    if all(value is None for value in material.values()):
        return None
    blob = json.dumps(material, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _id_key(rid: object) -> tuple[str, object]:
    """Hashable correlation key for an UNTRUSTED JSON-RPC id (review A2).

    The id is attacker-controlled on the response side, and Python sets need
    hashable members — so the raw value is never put in one. str stays str;
    numbers keep numeric equality (1 == 1.0, as JSON-RPC intends) but bool is
    NOT a number here, since ``True == 1`` would alias a reply to another call;
    anything else (list, dict, null, ...) is keyed by its canonical JSON text.
    """
    if isinstance(rid, str):
        return ("str", rid)
    if isinstance(rid, (int, float)) and not isinstance(rid, bool):
        return ("num", rid)
    return ("json", json.dumps(rid, sort_keys=True, ensure_ascii=False))


@dataclass(frozen=True)
class _RawFrame:
    """One newline-delimited record read from a peer stream (review A4)."""

    text: str          # full line, or for an over-long line the kept prefix
    total_chars: int   # full length including the trailing newline
    overlong: bool


def _iter_frames(stream: IO[str], limit: int = MAX_FRAME_CHARS,
                 on_overlong_chunk: Callable[[str], None] | None = None
                 ) -> Iterator[_RawFrame]:
    """Yield one `_RawFrame` per line, buffering at most `limit` characters (A4).

    `readline(limit + 1)` returns at most `limit + 1` chars, so a peer that
    never sends a newline cannot make the proxy hold an unbounded line in
    memory. A line <= `limit` chars is normal (whole line in `text`). A longer
    line is drained in bounded chunks: when `on_overlong_chunk` is given every
    chunk is handed to it IN ORDER as it is read (monitor/passthrough stream
    the original bytes through without ever holding them); the yielded frame
    carries only the first `limit` chars, the FULL length (`total_chars`) and
    `overlong=True`.
    """
    while True:
        first = stream.readline(limit + 1)
        if not first:
            return
        if len(first) <= limit:
            yield _RawFrame(first, len(first), False)
            continue
        total = len(first)
        if on_overlong_chunk is not None:
            on_overlong_chunk(first)
        if not first.endswith("\n"):
            while True:
                chunk = stream.readline(limit + 1)
                if not chunk:
                    break
                total += len(chunk)
                if on_overlong_chunk is not None:
                    on_overlong_chunk(chunk)
                if chunk.endswith("\n") or len(chunk) <= limit:
                    break
        yield _RawFrame(first[:limit], total, True)


class _BoundedIdSet:
    """FIFO-bounded set of pending JSON-RPC id keys (review A4).

    Request ids whose response never arrives used to grow `_pending_calls` /
    `_pending_listings` without limit. Now the OLDEST id is evicted once
    `limit` ids are pending; a late response for it is still inspected by the
    C3 untracked-response path, so eviction loses only the specialised tracked
    treatment, never the scan. Set-like equality keeps tests/readers simple.
    """

    def __init__(self, limit: int = MAX_PENDING_IDS) -> None:
        self._limit = limit
        self._items: dict[tuple[str, object], None] = {}

    def add(self, key: tuple[str, object]) -> None:
        if key in self._items:
            return
        self._items[key] = None
        while len(self._items) > self._limit:
            del self._items[next(iter(self._items))]

    def discard(self, key: tuple[str, object]) -> None:
        self._items.pop(key, None)

    def __contains__(self, key: object) -> bool:
        return key in self._items

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[tuple[str, object]]:
        return iter(self._items)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _BoundedIdSet):
            return self._items.keys() == other._items.keys()
        if isinstance(other, (set, frozenset)):
            return set(self._items) == other
        return NotImplemented


class Proxy:
    """stdio proxy: the agent's 'server' is us; the real server is our child."""

    def __init__(
        self,
        server_cmd: list[str],
        mode: str = "passthrough",
        trace_path: str | None = None,
        policy: Policy | None = None,
        mask_secrets: bool = False,
    ) -> None:
        if not server_cmd:
            raise ValueError("server_cmd must not be empty")
        self.server_cmd = server_cmd
        self.mode = mode
        self.policy = policy or DEFAULT_POLICY
        self.mask_secrets = mask_secrets
        if trace_path is None:
            # Microseconds keep two sessions started in the same second on
            # distinct files (review A5; the recorder itself only appends).
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
            trace_path = os.path.join(DEFAULT_TRACE_DIR, f"session-{stamp}.jsonl")
        self.trace_path = trace_path

        self._child: subprocess.Popen[str] | None = None
        self._shutting_down = threading.Event()
        self._frames = 0
        self._frames_lock = threading.Lock()
        # Both pumps may write protocol lines to our stdout (the S2C pump
        # forwards server frames; the C2S pump can emit synthetic errors for
        # policy-blocked requests). One lock keeps lines from interleaving.
        self._stdout_lock = threading.Lock()
        # ids of in-flight tools/call requests (monitor mode) so the matching
        # S2C response can be scanned. Set add/discard from the two pump
        # threads are single C-level ops under the GIL — atomic enough here.
        # Members are _id_key(rid) keys, never raw ids (review A2).
        self._pending_calls: _BoundedIdSet = _BoundedIdSet(MAX_PENDING_IDS)
        # ids of in-flight tools/list requests (B1 defense): responses carry
        # tool DESCRIPTIONS — agent-readable text that must be scanned too.
        self._pending_listings: _BoundedIdSet = _BoundedIdSet(MAX_PENDING_IDS)
        # B2 tool-integrity: fingerprint of each tool seen in a listing
        # (name -> digest of description+schema). A mid-session CHANGE is
        # the rug-pull: the user approved the original, not the new one.
        self._tool_fingerprints: dict[str, str] = {}
        # tools quarantined in enforce mode after a redefinition — a call
        # to one is BLOCKED request-side for the rest of the session.
        self._quarantined_tools: set[str] = set()
        # C1: reduced request batches (enforce) wait for every forwarded id to be
        # answered before ONE response array reaches the agent. `_id_batch` maps a
        # forwarded element's _id_key to its batch; `_outbox` holds agent-bound
        # messages produced while holding a server line (immediates + completed
        # arrays), as (line, batch_id_for_trace_or_None).
        self._pending_batches: dict[int, _PendingBatch] = {}
        self._id_batch: dict[tuple[str, object], int] = {}
        self._outbox: list[tuple[str, int | None]] = []
        self._batch_seq = 0
        self.recorder: TraceRecorder | None = None  # bound in run()

    # -- lifecycle ---------------------------------------------------------

    def run(self) -> int:
        """Run until the session ends. Returns the child's exit code."""
        for stream in (sys.stdin, sys.stdout):
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure is not None:
                try:
                    # MCP mandates UTF-8 on stdio; errors="replace" means a
                    # non-conformant peer degrades to U+FFFD instead of crashing us.
                    reconfigure(encoding="utf-8", errors="replace")
                except (ValueError, OSError):
                    pass

        recorder = TraceRecorder(self.trace_path, mask_secrets=self.mask_secrets)
        self.recorder = recorder
        try:
            child = subprocess.Popen(
                self.server_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=1,  # line-buffered — MCP framing is one JSON doc per line
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except OSError as exc:
            print(f"[agentshield] failed to spawn server: {exc}", file=sys.stderr)
            recorder.close()
            return 127

        self._child = child
        recorder.session_start(argv=self.server_cmd, pid=child.pid)
        print(
            f"[agentshield] shielded pid={child.pid} cmd={' '.join(self.server_cmd)} "
            f"mode={self.mode} trace={self.trace_path}"
            + (" mask-secrets" if self.mask_secrets else ""),
            file=sys.stderr,
        )

        pumps = [
            threading.Thread(target=self._pump_c2s, args=(child,), name="agent->server", daemon=True),
            threading.Thread(target=self._pump_s2c, args=(child,), name="server->agent", daemon=True),
            threading.Thread(target=self._pump_stderr, args=(child,), name="server-stderr", daemon=True),
        ]
        for pump in pumps:
            pump.start()

        exit_code = 0
        try:
            exit_code = child.wait()
            # POSIX wait() reports signal deaths as negatives (e.g. -9 for
            # SIGKILL), but a process exit status is unsigned 8-bit — the OS
            # would wrap -9 to 247. Normalize here so the trace's session_end
            # exit_code and our own exit status always agree (on Windows
            # TerminateProcess already yields a positive 1).
            exit_code &= 0xFF
        except KeyboardInterrupt:
            print("[agentshield] interrupted — shutting child down", file=sys.stderr)
            exit_code = 130
        finally:
            self._shutdown()
            for pump in pumps:
                pump.join(timeout=2.0)
            recorder.session_end(exit_code=exit_code, frames=self._frame_count())
            recorder.close()
        return exit_code

    # -- pumps -------------------------------------------------------------

    def _pump_c2s(self, child: subprocess.Popen[str]) -> None:
        """Agent -> server. When the agent hangs up, we hang up on the child."""
        try:
            stream_overlong = self.mode != "enforce"

            def forward_chunk(chunk: str) -> None:
                if not self._shutting_down.is_set():
                    assert child.stdin is not None
                    child.stdin.write(chunk)
                    child.stdin.flush()

            for frame in _iter_frames(
                sys.stdin,
                on_overlong_chunk=forward_chunk if stream_overlong else None,
            ):
                if frame.overlong:
                    decision = self._process_overlong_c2s(frame)
                    if self.recorder:
                        self.recorder.frame("C2S", frame.text, verdict=decision.verdict,
                                            raw_chars=frame.total_chars)
                    self._bump_frames()
                    for reply in decision.replies:
                        with self._stdout_lock:
                            sys.stdout.write(reply)
                            sys.stdout.flush()
                    continue
                line = frame.text
                decision = self._inspect_requests(line)
                forwarded = (decision.forward
                             if decision.forward is not None and decision.forward != line
                             else None)
                if self.recorder:
                    self.recorder.frame("C2S", line, verdict=decision.verdict,
                                        forwarded=forwarded)
                self._bump_frames()
                # Local replies are protocol messages to the agent (a blocked
                # single request, or a batch answered locally in one array).
                for reply in decision.replies:
                    with self._stdout_lock:
                        sys.stdout.write(reply)
                        sys.stdout.flush()
                if decision.forward is None:
                    continue
                self._note_tool_call(decision.forward)
                if not self._shutting_down.is_set():
                    assert child.stdin is not None
                    child.stdin.write(decision.forward)
                    child.stdin.flush()
        except (ValueError, OSError):
            pass  # streams close during shutdown — expected, not an error
        finally:
            self._shutdown()

    def _pump_s2c(self, child: subprocess.Popen[str]) -> None:
        """Server -> agent. Our stdout carries protocol lines ONLY."""
        try:
            assert child.stdout is not None
            stream_overlong = self.mode != "enforce"

            def forward_chunk(chunk: str) -> None:
                with self._stdout_lock:
                    sys.stdout.write(chunk)
                    sys.stdout.flush()

            for frame in _iter_frames(
                child.stdout,
                on_overlong_chunk=forward_chunk if stream_overlong else None,
            ):
                if frame.overlong:
                    verdict, out_line = self._process_overlong_s2c(frame)
                    forwarded = (out_line
                                 if out_line is not None and out_line != frame.text
                                 else None)
                    if self.recorder:
                        self.recorder.frame("S2C", frame.text, verdict=verdict,
                                            forwarded=forwarded,
                                            raw_chars=frame.total_chars)
                    self._bump_frames()
                    outgoing = self._drain_outbox()
                    with self._stdout_lock:
                        if out_line is not None:
                            sys.stdout.write(out_line)
                        for out, batch_id in outgoing:
                            if batch_id is not None and self.recorder:
                                self.recorder.batch_reply(out, batch_id)
                            sys.stdout.write(out)
                        sys.stdout.flush()
                    continue
                line = frame.text
                verdict, out_line = self._process_response(line)
                forwarded = (out_line
                             if out_line is not None and out_line != line
                             else None)
                if self.recorder:
                    self.recorder.frame("S2C", line, verdict=verdict, forwarded=forwarded)
                self._bump_frames()
                outgoing = self._drain_outbox()
                with self._stdout_lock:
                    if out_line is not None:
                        sys.stdout.write(out_line)  # enforce may rewrite; trace keeps the original
                    for out, batch_id in outgoing:
                        if batch_id is not None and self.recorder:
                            self.recorder.batch_reply(out, batch_id)
                        sys.stdout.write(out)
                    sys.stdout.flush()
        except (ValueError, OSError):
            pass
        finally:
            # However this pump ends — child EOF, a closed stream, or an
            # unexpected exception mid-frame — the session must END, not hang:
            # this is what lets child.wait() in run() return (review A1).
            self._shutdown()

    def _pump_stderr(self, child: subprocess.Popen[str]) -> None:
        """Server diagnostics -> our stderr (never the protocol channel)."""
        try:
            assert child.stderr is not None

            def stream_chunk(chunk: str) -> None:
                sys.stderr.write(chunk)
                sys.stderr.flush()

            for frame in _iter_frames(child.stderr, on_overlong_chunk=stream_chunk):
                if frame.overlong:
                    continue  # already streamed chunk by chunk
                sys.stderr.write(frame.text)
                sys.stderr.flush()
        except (ValueError, OSError):
            pass

    # -- monitor-mode scanning (M2) ----------------------------------------

    # -- request-side policy (M3) -------------------------------------------

    # -- C1: batched requests (JSON-RPC 2.0) --------------------------------

    def _inspect_requests(self, line: str) -> _RequestDecision:
        """C1 entry point for the C2S pump: one frame OR a JSON-RPC batch.

        Single frames keep `_inspect_request`'s exact contract (a BLOCK returns
        the synthetic error line, otherwise the line is forwarded untouched).
        A JSON ARRAY is a batch: each object element is inspected on its own and
        in enforce a reduced batch's local replies are HELD in a `_PendingBatch`
        until the server has answered every forwarded element, so the agent gets
        ONE protocol-valid response array. Non-object elements are invalid and
        answered locally with the spec's -32600 Invalid Request error.
        """
        if self.mode == "passthrough":
            return _RequestDecision(None, [], line)
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return self._malformed_c2s(line, "line is not valid JSON", parse_error=True)
        if isinstance(doc, list):
            return self._inspect_batch(doc, line)
        if not isinstance(doc, dict):
            return self._malformed_c2s(
                line, "JSON-RPC frame is not an object or batch", parse_error=False)
        verdict, block_line = self._inspect_request_doc(doc)
        if block_line is not None:
            return _RequestDecision(verdict, [block_line], None)
        return _RequestDecision(verdict, [], line)

    def _malformed_verdict(self, line: str, what: str) -> dict:
        """Verdict for a frame the semantic layer cannot parse (C2).

        Always BLOCK (fail closed): a parser differential is not a bet to take.
        The raw text is still scanned for the record — same engine, same caps,
        same redaction walk as every other string the proxy sees — and the
        synthetic HIGH `malformed-frame` hit carries the structural reason.
        """
        v = _fail_closed(scan(line), len(line))
        hits = [h.to_json() for h in v.hits]
        hits.append(_malformed_hit(what).to_json())
        return {
            "action": BLOCK,
            "engine": ENGINE,
            "scanned_chars": v.scanned_chars,
            "truncated": v.truncated,
            "hits": hits,
            "redactions": [r.to_json() for r in v.redactions],
        }

    def _report_malformed(self, verdict: dict) -> None:
        rules = ", ".join(dict.fromkeys(h["rule"] for h in verdict["hits"])) or "-"
        print(
            f"[agentshield] verdict id=None action={verdict['action']} mode={self.mode} "
            f"enforced={verdict.get('enforced', '-')} rules={rules} "
            f"secrets={len(verdict['redactions'])}",
            file=sys.stderr,
        )

    def _overlong_reason(self, frame: _RawFrame) -> str:
        return (f"frame exceeds the {MAX_FRAME_CHARS:,}-character limit "
                f"({frame.total_chars:,} chars total; drained without full buffering)")

    def _process_overlong_c2s(self, frame: _RawFrame) -> _RequestDecision:
        """A4: an over-long agent frame — malformed and handled per mode.

        passthrough/monitor already streamed every byte to the server; enforce
        withheld it (never forwarded) and answers -32700 locally.
        """
        if self.mode == "passthrough":
            return _RequestDecision(None, [], None)
        decision = self._malformed_c2s(frame.text, self._overlong_reason(frame),
                                       parse_error=True)
        if self.mode == "monitor":
            return _RequestDecision(decision.verdict, [], None)
        return decision

    def _process_overlong_s2c(self, frame: _RawFrame) -> tuple[dict | None, str | None]:
        """A4: an over-long server frame — same policy as C2 malformed lines.

        enforce: withheld, replaced by `-32700 Parse error` (id null).
        monitor: verdict recorded, bytes already streamed untouched.
        passthrough: no verdict, bytes already streamed untouched.
        """
        if self.mode == "passthrough":
            return None, None
        verdict, out = self._malformed_s2c(frame.text, self._overlong_reason(frame),
                                           parse_error=True)
        if self.mode == "monitor":
            return verdict, None
        return verdict, out

    def _malformed_s2c(self, line: str, what: str, *, parse_error: bool) -> tuple[dict, str]:
        verdict = self._malformed_verdict(line, what)
        out = line
        if self.mode == "enforce":
            verdict["enforced"] = "withheld-malformed"
            frame = _parse_error_frame() if parse_error else _invalid_frame()
            out = json.dumps(frame, ensure_ascii=False) + "\n"
        self._report_malformed(verdict)
        return verdict, out

    def _malformed_c2s(self, line: str, what: str, *, parse_error: bool) -> _RequestDecision:
        verdict = self._malformed_verdict(line, what)
        if self.mode == "enforce":
            verdict["enforced"] = "withheld-malformed"
            frame = _parse_error_frame() if parse_error else _invalid_frame()
            reply = json.dumps(frame, ensure_ascii=False) + "\n"
            self._report_malformed(verdict)
            return _RequestDecision(verdict, [reply], None)
        self._report_malformed(verdict)
        return _RequestDecision(verdict, [], line)

    def _inspect_batch(self, docs: list[Any], line: str) -> _RequestDecision:
        if not docs:
            return _RequestDecision(None, [], line)
        summaries: list[dict] = []
        all_hits: list[dict] = []
        all_redactions: list[dict] = []
        actions: list[str] = []
        forwarded: list[Any] = []
        local: list[dict] = []
        local_actions: list[str] = []
        scanned_chars = 0
        truncated = False
        dropped = False

        for index, element in enumerate(docs):
            if not isinstance(element, dict):
                if self.mode == "enforce":
                    dropped = True
                v = scan(element) if isinstance(element, str) else None
                if v is not None and v.truncated:
                    v = _fail_closed(v, len(element))
                action = v.action if v is not None else ALLOW
                sc = v.scanned_chars if v is not None else 0
                tr = bool(v.truncated) if v is not None else False
                if v is not None:
                    all_hits.extend({**h.to_json(), "element": index} for h in v.hits)
                    all_redactions.extend({**r.to_json(), "element": index}
                                          for r in v.redactions)
                summary: dict[str, Any] = {
                    "index": index, "type": _json_type(element), "id": None,
                    "action": action, "invalid": True,
                }
                if self.mode == "enforce":
                    summary["enforced"] = "replaced-invalid"
                    local.append(_invalid_request_element())
                    local_actions.append(action)
                summary["scanned_chars"] = sc
                summary["truncated"] = tr
                summaries.append(summary)
                actions.append(action)
                scanned_chars += sc
                truncated = truncated or tr
                continue

            verdict, block_line = self._inspect_request_doc(element)
            if verdict is not None:
                action = verdict["action"]
                sc = int(verdict.get("scanned_chars", 0))
                tr = bool(verdict.get("truncated", False))
                all_hits.extend({**h, "element": index} for h in verdict.get("hits", []))
                all_redactions.extend({**r, "element": index}
                                      for r in verdict.get("redactions", []))
                enforced = verdict.get("enforced")
            else:
                action, sc, tr, enforced = ALLOW, 0, False, None
            summary = {
                "index": index, "type": "object", "id": element.get("id"),
                "action": action, "invalid": False,
            }
            if enforced:
                summary["enforced"] = enforced
            summary["scanned_chars"] = sc
            summary["truncated"] = tr
            summaries.append(summary)
            actions.append(action)
            scanned_chars += sc
            truncated = truncated or tr

            if self.mode == "enforce" and block_line is not None:
                dropped = True
                local.append(json.loads(block_line))
                local_actions.append(action)
            else:
                forwarded.append(element)

        verdict = {
            "action": _strongest(actions),
            "engine": ENGINE,
            "scanned_chars": scanned_chars,
            "truncated": truncated,
            "hits": all_hits,
            "redactions": all_redactions,
            "elements": summaries,
        }
        if self.mode != "enforce":
            return _RequestDecision(verdict, [], line)

        labels = [s["enforced"] for s in summaries if "enforced" in s]
        enforced_overall = _overall_request_enforced(labels)
        if enforced_overall:
            verdict["enforced"] = enforced_overall

        if not dropped:
            return _RequestDecision(verdict, [], line)

        if not forwarded:
            return _RequestDecision(
                verdict, [json.dumps(local, ensure_ascii=False) + "\n"], None)

        forward_line = json.dumps(forwarded, ensure_ascii=False) + "\n"
        awaited: list[tuple[tuple[str, object], object]] = []
        for element in forwarded:
            if isinstance(element, dict) and element.get("id") is not None:
                rid = element["id"]
                awaited.append((_id_key(rid), rid))
        if not awaited:
            # Only notifications left to forward: nothing to hold answers for.
            return _RequestDecision(
                verdict, [json.dumps(local, ensure_ascii=False) + "\n"], forward_line)

        self._batch_seq += 1
        batch_id = self._batch_seq
        batch = _PendingBatch(id=batch_id, synthetic=local,
                              synthetic_actions=local_actions)
        for key, raw_id in awaited:
            batch.awaited[key] = raw_id
            self._id_batch.setdefault(key, batch_id)
        self._pending_batches[batch_id] = batch
        while len(self._pending_batches) > MAX_PENDING_BATCHES:
            self._drop_pending_batch(next(iter(self._pending_batches)))
        verdict["batch"] = batch_id
        return _RequestDecision(verdict, [], forward_line)

    def _drop_pending_batch(self, batch_id: int) -> None:
        """Drop one pending C1 batch and record it incomplete (A4 cap / shutdown)."""
        batch = self._pending_batches.pop(batch_id, None)
        if batch is None:
            return
        for key in batch.awaited:
            if self._id_batch.get(key) == batch.id:
                del self._id_batch[key]
        rec = self.recorder
        temporary = None
        if rec is None:
            temporary = TraceRecorder(self.trace_path, mask_secrets=self.mask_secrets)
            rec = temporary
        try:
            rec.batch_incomplete(batch.id, list(batch.awaited.values()))
        finally:
            if temporary is not None:
                temporary.close()

    def _inspect_request(self, line: str) -> tuple[dict | None, str | None]:
        """Check a C2S tools/call request against the policy.

        Returns (verdict_json_or_None, synthetic_response_or_None).
        synthetic_response is non-None only in enforce mode when the call
        is BLOCKED BEFORE reaching the server (deny/allow-list or
        high-severity arg rule) — prevention at the request boundary.

        monitor: record the verdict, forward untouched (same promise as
        on responses). REDACT verdicts on requests mean "recorded,
        forwarded" — v1 never rewrites arguments (tool semantics could
        break). passthrough mode skips everything (M1 promise).
        """
        if self.mode == "passthrough":
            return None, None
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return None, None
        if not isinstance(doc, dict):
            return None, None
        return self._inspect_request_doc(doc)

    def _inspect_request_doc(self, doc: dict) -> tuple[dict | None, str | None]:
        """Policy-check one already-parsed request object (single frame or batch element)."""
        if doc.get("method") != "tools/call":
            return None, None
        rid = doc.get("id")
        if rid is None:
            return None, None
        params = doc.get("params")
        if not isinstance(params, dict):
            params = {}
        tool = params.get("name")
        arguments = params.get("arguments")
        # Quarantine membership only means something for a string name — and a
        # list/dict name must never reach the set lookup (review A3).
        is_quarantined = isinstance(tool, str) and tool in self._quarantined_tools

        hits: list = []
        if isinstance(tool, str):
            if is_quarantined:
                # B2: a tool REDEFINED mid-session is quarantined in
                # enforce mode — nothing answering under that name now is
                # what the user approved at listing time.
                hits.append(_redefinition_hit(tool))
            violation = self.policy.check_tool(tool)
            if violation:
                hits.append(_tool_violation_hit(violation, tool))
        args_json = (
            json.dumps(arguments, sort_keys=True, ensure_ascii=False)
            if isinstance(arguments, dict)
            else ""
        )
        arg_verdict = self.policy.inspect_arguments(args_json)
        hits.extend(arg_verdict.hits)

        if not hits:
            return None, None
        # One escalation decision over ALL request hits (tool violation +
        # arg rules) — same severity model as the response scanner.
        action = decide(tuple(hits))
        verdict = Verdict(
            action, tuple(hits), len(args_json), arg_verdict.truncated, ()
        ).to_json()

        blocked = self.mode == "enforce" and action == "BLOCK"
        if blocked:
            verdict["enforced"] = "quarantined" if is_quarantined else "blocked-request"
        rules = ", ".join(dict.fromkeys(h["rule"] for h in verdict["hits"])) or "-"
        print(
            f"[agentshield] request id={rid} tool={tool!r} action={action} "
            f"mode={self.mode} enforced={verdict.get('enforced', '-')} rules={rules}",
            file=sys.stderr,
        )
        return verdict, (_synthetic_block(
            rid, verdict["hits"], reason="quarantine" if is_quarantined else "request"
        ) if blocked else None)

    def _note_tool_call(self, line: str) -> None:
        """Remember tools/call AND tools/list request ids for response scans.

        Cheap best-effort parse; skipped entirely in passthrough mode so
        M1 keeps its zero-added-work promise. A JSON ARRAY (batch) has its
        object elements noted exactly as single frames would be (C1).
        """
        if self.mode == "passthrough":
            return
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return
        elements = doc if isinstance(doc, list) else [doc]
        for element in elements:
            if not isinstance(element, dict) or "id" not in element:
                continue
            method = element.get("method")
            if method == "tools/call":
                self._pending_calls.add(_id_key(element["id"]))
            elif method == "tools/list":
                self._pending_listings.add(_id_key(element["id"]))

    def _scan_response(self, line: str) -> dict | None:
        """Scan a tools/call response, verdict only (kept for tests/readers)."""
        data, _out = self._process_response(line)
        return data

    def _process_response(self, line: str) -> tuple[dict | None, str | None]:
        """Scan a tracked tools/call response; decide what to forward.

        Returns (verdict_json_or_None, line_to_forward_or_None). None means
        NOTHING goes to the agent for this server line right now: an awaited
        element is held inside a pending request batch (C1), anything
        agent-bound is queued in the outbox.

        monitor: forward unchanged, verdict recorded (M2 promise).
        enforce (M3): BLOCK -> synthetic tool error replaces the frame;
        REDACT (or any secret finding) -> flagged spans masked. The
        recorder keeps the ORIGINAL bytes either way (ADR-001: the trace
        never loses bytes; the rewritten line rides in "forwarded").
        """
        if self.mode == "passthrough":
            return None, line
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return self._malformed_s2c(line, "line is not valid JSON", parse_error=True)
        if isinstance(doc, list):
            return self._process_server_line(doc, line)
        if not isinstance(doc, dict):
            return self._malformed_s2c(
                line, "JSON-RPC frame is not an object or batch", parse_error=False)
        rid = doc.get("id")
        if rid is None:
            return self._process_notification(doc, line)
        if "method" in doc:
            # C3: a server-initiated request is never a response — even when
            # its id collides with an in-flight call, it must not consume it.
            return self._process_unsolicited(doc, line, "request")
        # Correlate through a hashable key, never the raw (attacker-chosen) id:
        # a list/dict id must not crash the lookup, and `true` must not alias 1.
        key = _id_key(rid)
        batch_id = self._id_batch.get(key)
        if batch_id is not None and batch_id in self._pending_batches:
            return self._process_server_line([doc], line, single=True)
        if key in self._pending_listings:
            self._pending_listings.discard(key)
            return self._process_tools_list(doc, line)
        if key not in self._pending_calls:
            # C3: an untracked response (e.g. initialize `instructions` or a
            # duplicate reply) is still agent-readable text — scan it.
            return self._process_unsolicited(doc, line, "response")
        self._pending_calls.discard(key)
        return self._process_tool_result(doc, line)

    def _process_unsolicited(self, doc: dict, line: str,
                             kind: str) -> tuple[dict | None, str | None]:
        """C3 — scan a server-initiated request, notification, or untracked response.

        The agent did not ask for this frame, but its text is still
        agent-readable: a sampling request's messages, a log notification's
        data, or the handshake response's `instructions`. Every string VALUE
        is scanned with the same engine and caps as a tool result.

        monitor: verdict recorded, bytes untouched (the absolute promise).
        enforce: BLOCK withholds the frame — a request or notification is
        dropped (out None), an untracked response becomes a synthetic JSON-RPC
        error with the same id so a waiting client fails loudly instead of
        hanging; REDACT or secret findings are masked in place and the frame
        stays valid JSON. Clean frames stay byte-identical. `kind` is
        "request", "notification" or "response" and decides only what a BLOCK
        turns into.
        """
        leaves = _frame_leaves(doc)
        if not leaves:
            return None, line
        buf, reps = _join_leaves(leaves)
        verdict = _fail_closed(_tag_where(scan(buf), reps), len(buf))
        data = verdict.to_json()
        out: str | None = line
        if self.mode == "enforce":
            if verdict.action == BLOCK:
                if kind == "request":
                    data["enforced"] = "withheld-request"
                    out = None
                elif kind == "notification":
                    data["enforced"] = "withheld-notification"
                    out = None
                else:
                    out = _synthetic_error(doc.get("id"), data["hits"])
                    data["enforced"] = "blocked"
            elif verdict.action == REDACT or verdict.redactions:
                if _mask_leaves(leaves, verdict.hits, verdict.redactions):
                    out = json.dumps(doc, ensure_ascii=False) + "\n"
                    data["enforced"] = "redacted"
        if data["action"] != ALLOW or data.get("enforced"):
            rules = ", ".join(dict.fromkeys(hit["rule"] for hit in data["hits"])) or "-"
            print(
                f"[agentshield] verdict id={doc.get('id')} action={data['action']} "
                f"mode={self.mode} enforced={data.get('enforced', '-')} "
                f"rules={rules} secrets={len(data['redactions'])}",
                file=sys.stderr,
            )
        return data, out

    # -- C1: S2C batches and held batch replies -----------------------------

    def _serve_doc(self, doc: dict, element_line: str) -> tuple[dict | None, str | None, bool]:
        """Process one object element exactly as a single frame would be.

        Returns (verdict_json, out_line, was_tracked). `was_tracked` is True
        when the id belonged to`_pending_calls` / `_pending_listings`.
        """
        rid = doc.get("id")
        if rid is None:
            data, out = self._process_notification(doc, element_line)
            return data, out, False
        if "method" in doc:
            data, out = self._process_unsolicited(doc, element_line, "request")
            return data, out, False
        key = _id_key(rid)
        if key in self._pending_listings:
            self._pending_listings.discard(key)
            data, out = self._process_tools_list(doc, element_line)
            return data, out, True
        if key in self._pending_calls:
            self._pending_calls.discard(key)
            data, out = self._process_tool_result(doc, element_line)
            return data, out, True
        data, out = self._process_unsolicited(doc, element_line, "response")
        return data, out, False

    @staticmethod
    def _summary_fields(data: dict | None) -> tuple[str, int, bool, str | None]:
        if not data:
            return ALLOW, 0, False, None
        enforced = data.get("enforced")
        return (
            str(data.get("action", ALLOW)),
            int(data.get("scanned_chars", 0) or 0),
            bool(data.get("truncated", False)),
            str(enforced) if enforced is not None else None,
        )

    @staticmethod
    def _element_summary(index: int, kind: str, rid: object, action: str,
                         invalid: bool, enforced: str | None,
                         scanned_chars: int, truncated: bool) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "index": index, "type": kind, "id": rid,
            "action": action, "invalid": invalid,
        }
        if enforced:
            summary["enforced"] = enforced
        summary["scanned_chars"] = scanned_chars
        summary["truncated"] = truncated
        return summary

    def _process_server_line(self, docs: list[Any], line: str,
                             single: bool = False) -> tuple[dict | None, str | None]:
        """C1: a JSON-RPC server line that is an array (a batch), or a single
        response whose id is awaited by a pending request batch.

        Held mode (some element's id is awaited by a pending request batch):
        awaited elements are inspected per element and HELD inside their batch
        until every forwarded id is answered; nothing else in the line is
        merged into the combined reply. An unsolicited response or a
        notification leaves as its OWN single message, an invalid element as
        its own -32600 message, in element order before completed arrays.
        Returns out_line=None (the pump drains the outbox).

        Ordinary mode: per-element verdict + enforcement, the array shape
        survives; a clean batch is byte-identical. Invalid (non-object)
        elements are recorded and, in enforce, replaced by -32600.
        """
        held = False
        for element in docs:
            if not isinstance(element, dict) or element.get("id") is None:
                continue
            key = _id_key(element["id"])
            batch_id = self._id_batch.get(key)
            if batch_id is not None and batch_id in self._pending_batches:
                held = True
                break

        summaries: list[dict] = []
        all_hits: list[dict] = []
        all_redactions: list[dict] = []
        actions: list[str] = []
        output: list[Any] = []
        immediates: list[str] = []
        completed: list[tuple[str, int | None]] = []
        touched: set[int] = set()
        scanned_chars = 0
        truncated = False
        changed = False

        for index, element in enumerate(docs):
            element_line = line if single else json.dumps(element, ensure_ascii=False) + "\n"
            if not isinstance(element, dict):
                v = scan(element) if isinstance(element, str) else None
                if v is not None and v.truncated:
                    v = _fail_closed(v, len(element))
                action = v.action if v is not None else ALLOW
                sc = v.scanned_chars if v is not None else 0
                tr = bool(v.truncated) if v is not None else False
                if v is not None:
                    all_hits.extend({**h.to_json(), "element": index} for h in v.hits)
                    all_redactions.extend({**r.to_json(), "element": index}
                                          for r in v.redactions)
                enforced = "replaced-invalid" if self.mode == "enforce" else None
                summaries.append(self._element_summary(
                    index, _json_type(element), None, action, True, enforced, sc, tr))
                actions.append(action)
                scanned_chars += sc
                truncated = truncated or tr
                if self.mode == "enforce":
                    replacement = _invalid_request_element()
                    if held:
                        immediates.append(json.dumps(replacement, ensure_ascii=False) + "\n")
                    else:
                        output.append(replacement)
                        changed = True
                continue

            rid = element.get("id")
            if rid is None:
                data, note_out = self._process_notification(element, element_line)
                if data is not None:
                    action, sc, tr, enforced = self._summary_fields(data)
                    summaries.append(self._element_summary(
                        index, "object", None, action, False, enforced, sc, tr))
                    actions.append(action)
                    scanned_chars += sc
                    truncated = truncated or tr
                    all_hits.extend({**h, "element": index} for h in data.get("hits", []))
                    all_redactions.extend({**r, "element": index}
                                          for r in data.get("redactions", []))
                if self.mode == "enforce" and note_out is None:
                    changed = True  # C3: a blocked notification is dropped from the batch
                elif held:
                    immediates.append(note_out if note_out is not None else element_line)
                elif self.mode == "enforce" and note_out is not None and note_out != element_line:
                    output.append(json.loads(note_out))
                    changed = True
                else:
                    output.append(element)
                continue

            key = _id_key(rid)
            batch_id = self._id_batch.get(key)
            batch = self._pending_batches.get(batch_id) if batch_id is not None else None
            if batch is not None and key in batch.awaited:
                data, held_out, _tracked = self._serve_doc(element, element_line)
                batch.awaited.pop(key, None)
                if self._id_batch.get(key) == batch.id:
                    del self._id_batch[key]
                received = json.loads(held_out) if held_out is not None else element
                batch.received.append(received)
                action, sc, tr, enforced = self._summary_fields(data)
                batch.received_actions.append(action)
                summaries.append(self._element_summary(
                    index, "object", rid, action, False, enforced, sc, tr))
                actions.append(action)
                scanned_chars += sc
                truncated = truncated or tr
                if data is not None:
                    all_hits.extend({**h, "element": index} for h in data.get("hits", []))
                    all_redactions.extend({**r, "element": index}
                                          for r in data.get("redactions", []))
                touched.add(batch.id)
                if not batch.awaited:
                    del self._pending_batches[batch.id]
                    combined = json.dumps(batch.synthetic + batch.received,
                                          ensure_ascii=False) + "\n"
                    completed.append((combined, batch.id))
                continue

            data, proc_out, tracked = self._serve_doc(element, element_line)
            if data is None and not tracked:
                if held:
                    immediates.append(element_line)
                else:
                    output.append(element)
                continue
            action, sc, tr, enforced = self._summary_fields(data)
            summaries.append(self._element_summary(
                index, "object", rid, action, False, enforced, sc, tr))
            actions.append(action)
            scanned_chars += sc
            truncated = truncated or tr
            if data is not None:
                all_hits.extend({**h, "element": index} for h in data.get("hits", []))
                all_redactions.extend({**r, "element": index}
                                      for r in data.get("redactions", []))
            if held:
                if proc_out is not None:
                    immediates.append(proc_out if proc_out != element_line else element_line)
            elif self.mode == "enforce" and proc_out is None:
                changed = True  # C3: a blocked request/notification element is dropped
            elif self.mode == "enforce" and proc_out is not None and proc_out != element_line:
                output.append(json.loads(proc_out))
                changed = True
            else:
                output.append(element)

        if not summaries:
            return None, line

        verdict: dict[str, Any] = {
            "action": _strongest(actions),
            "engine": ENGINE,
            "scanned_chars": scanned_chars,
            "truncated": truncated,
            "hits": all_hits,
            "redactions": all_redactions,
            "elements": summaries,
        }
        if self.mode == "enforce":
            labels = [str(s["enforced"]) for s in summaries if "enforced" in s]
            enforced_overall = _overall_enforced(labels)
            if enforced_overall is not None:
                verdict["enforced"] = enforced_overall
        if held:
            if len(touched) == 1:
                verdict["batch"] = next(iter(touched))
            self._outbox.extend((ln, None) for ln in immediates)
            self._outbox.extend(completed)
            return verdict, None
        out_line: str | None = line
        if self.mode == "enforce" and changed:
            out_line = (json.dumps(output, ensure_ascii=False) + "\n") if output else None
        return verdict, out_line

    def _take_outgoing(self) -> list[str]:
        """Take queued agent-bound lines (immediates + completed batch arrays)."""
        return [line for line, _batch_id in self._drain_outbox()]

    def _drain_outbox(self) -> list[tuple[str, int | None]]:
        items = self._outbox
        self._outbox = []
        return items

    def _process_tool_result(self, doc: dict, line: str) -> tuple[dict | None, str]:
        """Scan and enforce ONE tools/call response — every string VALUE it carries.

        monitor: verdict recorded (hits outside content[].text citing their
        field), bytes untouched.
        enforce (M3): BLOCK -> the frame is replaced and the payload withheld: a
        result becomes the synthetic tool error, an `error` frame becomes a
        synthetic JSON-RPC error (same shape, D5); REDACT (or any secret
        finding) -> flagged spans masked in place, in the field where they
        occur (content text, structuredContent, an embedded resource, a
        resource_link, error.message/data). A structuredContent is never
        dropped: its strings are scanned, so it is masked like everything else
        and kept (strict clients require it). A payload over the scan budget is
        BLOCKed under `scan-budget-exceeded` — never a silent ALLOW (D3).
        The recorder keeps the ORIGINAL bytes either way (ADR-001).
        """
        leaves = _payload_leaves(doc)
        if not leaves:
            return None, line  # nothing readable at all: no verdict, frame flows
        buf, reps = _join_leaves(leaves)
        verdict = _fail_closed(_tag_where(scan(buf), reps), len(buf))
        data = verdict.to_json()

        out = line
        if self.mode == "enforce":
            if verdict.action == BLOCK:
                if "result" not in doc and "error" in doc:
                    out = _synthetic_error(doc.get("id"), data["hits"])  # an error stays an error
                else:
                    out = _synthetic_block(doc.get("id"), data["hits"])
                data["enforced"] = "blocked"
            elif verdict.action == REDACT or verdict.redactions:
                if _mask_leaves(leaves, verdict.hits, verdict.redactions):
                    out = json.dumps(doc, ensure_ascii=False) + "\n"
                    data["enforced"] = "redacted"

        if data["action"] != ALLOW or data.get("enforced"):
            rules = ", ".join(dict.fromkeys(hit["rule"] for hit in data["hits"])) or "-"
            print(
                f"[agentshield] verdict id={doc.get('id')} action={data['action']} "
                f"mode={self.mode} enforced={data.get('enforced', '-')} "
                f"rules={rules} secrets={len(data['redactions'])}",
                file=sys.stderr,
            )
        return data, out

    # -- B1: tool-description scanning (tools/list) -------------------------

    def _process_tools_list(self, doc: dict, line: str) -> tuple[dict | None, str]:
        """Scan a tools/list response: the tool DEFINITION is agent-readable text.

        The channel nobody scanned before (ATTACK_TAXONOMY B1, Invariant
        Labs' tool-poisoning): malicious instructions hidden in a tool's
        description reach the agent at listing time — the user never sees
        them. Same engine, same modes. Since review B2 (Dec 2) the scan covers
        every string VALUE of the definition except `name` — title, annotations,
        schema descriptions, enum/default strings, _meta, icons — in ONE buffer
        per tool, with the same scan budget as a result:

        monitor: verdicts recorded, listing forwarded untouched (a definition
                 over the budget is recorded as BLOCK `scan-budget-exceeded`,
                 truncated=true, and still forwarded byte-for-byte).
        enforce: per tool —
          BLOCK  -> every field that carries a hit is REPLACED with a warning
                    (the description keeps its historical message; the tool
                    stays listed; its persuasion is gone);
          over budget -> the definition is withheld WHOLE (D3, for definitions);
          REDACT / secret findings -> flagged spans masked in place ([REDACTED]).

        The trace keeps the ORIGINAL listing (ADR-001); the rewritten
        listing rides in "forwarded". Hits cite their field, `<tool>.<path>`
        (by position when the name is not a plain identifier).

        B2 tool-integrity: every listed tool is fingerprinted
        (every scanned field, never `name`). A tool whose fingerprint CHANGED
        since an earlier listing is a mid-session redefinition — the
        rug-pull. Enforce mode: the new description is WITHHELD and the
        tool is QUARANTINED (calls denied request-side) for the session.
        """
        out_doc = doc
        result = doc.get("result")
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            return None, line

        all_hits: list = []
        all_redactions: list = []
        per_tool: list[dict] = []
        entry_by_tool: dict[str | None, dict[str, object]] = {}  # name -> its per_tool entry (B2 may create it first)
        b2_withheld: set[str] = set()  # enforce: descriptions already withheld by B2
        scanned_chars = 0
        truncated = False
        changed = False

        for index, tool in enumerate(tools):
            if not isinstance(tool, dict):
                continue
            name = tool.get("name")
            label = name if isinstance(name, str) else "?"

            # -- B2: fingerprint before content scanning -------------------
            if isinstance(name, str):
                fp = _tool_fingerprint(tool)
                previous = self._tool_fingerprints.get(name)
                if fp is not None:
                    self._tool_fingerprints[name] = fp
                redefined = previous is not None and fp is not None and previous != fp
                # A quarantined tool STAYS withheld for the session. The agent
                # host re-lists whenever it likes (the mcp client re-lists on its
                # own after tools/list_changed), and the baseline above already
                # moved on the first rugged sighting — without this, the THIRD
                # listing would show the rugged definition as ordinary while
                # calls keep failing as REDEFINED (found via the metadata rug-pull
                # golden case, Dec 2; a poisoned description hid it until then
                # because content scanning re-withheld it every time).
                quarantined = (not redefined and self.mode == "enforce"
                               and name in self._quarantined_tools)
                if redefined or quarantined:
                    all_hits.append(_redefinition_hit(name))
                    new_entry = {"tool": name, "action": BLOCK, "redefined": True}
                    if self.mode == "enforce":
                        # The WHOLE definition goes, not only the description: the
                        # rugged title / annotations / schema are persuasion too.
                        tools[index] = tool = _quarantined_stub(name)
                        self._quarantined_tools.add(name)
                        b2_withheld.add(name)
                        new_entry["enforced"] = "withheld-description"
                        if quarantined:
                            new_entry["still_quarantined"] = True
                        changed = True
                    per_tool.append(new_entry)
                    entry_by_tool[name] = new_entry
                    print(
                        f"[agentshield] tool-integrity: {name!r} "
                        f"{'still quarantined' if quarantined else 'redefined mid-session'} "
                        f"(mode={self.mode}"
                        f", quarantined={'yes' if self.mode == 'enforce' else 'flagged'})",
                        file=sys.stderr,
                    )

            # -- content: every string VALUE of the definition, ONE buffer ----
            # (review B2, Dec 2 — until now only `description` was scanned, a
            # tool without one was skipped entirely, and an over-budget
            # description was flagged `truncated` but forwarded intact)
            leaves = _definition_leaves(tool, index)
            if not leaves:
                continue
            buf, reps = _join_leaves(leaves)
            v = _fail_closed(_tag_where(scan(buf), reps), len(buf))
            # the budget finding is about the DEFINITION, not one field: no address
            v = replace(v, hits=tuple(
                replace(h, where="", also_in=()) if h.rule == BUDGET_RULE else h for h in v.hits))
            scanned_chars += v.scanned_chars
            truncated = truncated or v.truncated
            if v.action == ALLOW and not v.redactions:
                continue
            all_hits.extend(v.hits)
            all_redactions.extend(v.redactions)

            entry = entry_by_tool.get(name)
            if entry is None:
                entry = {"tool": label, "action": v.action}
                per_tool.append(entry)
                if isinstance(name, str):
                    entry_by_tool[name] = entry
            if self.mode == "enforce" and isinstance(name, str):
                # B2 may already have withheld this description (rug-pull): the
                # content hits are still recorded and every OTHER field is still
                # enforced — only that description is not rewritten twice.
                enforced = _enforce_definition(tool, leaves, v, name in b2_withheld)
                if enforced:
                    entry.setdefault("enforced", enforced)
                    changed = True

        if not all_hits and not per_tool:
            return None, line

        action = decide(tuple(all_hits)) if all_hits else ALLOW
        data = Verdict(
            action, tuple(all_hits), scanned_chars, truncated, tuple(all_redactions)
        ).to_json()
        data["tools"] = per_tool
        enforced_labels = [e.get("enforced") for e in per_tool if e.get("enforced")]
        for enforced_label in _WITHHELD_ENFORCED_ORDER:
            if enforced_label in enforced_labels:
                data["enforced"] = enforced_label
                break
        if changed:
            out_doc = doc  # enforce rewrote descriptions in place

        rules = ", ".join(dict.fromkeys(h["rule"] for h in data["hits"])) or "-"
        names = ", ".join(str(e["tool"]) for e in per_tool) or "-"
        print(
            f"[agentshield] tools/list action={action} mode={self.mode} "
            f"enforced={data.get('enforced', '-')} tools={names} rules={rules} "
            f"secrets={len(all_redactions)}",
            file=sys.stderr,
        )
        # Forward the ORIGINAL line untouched unless enforce rewrote a
        # description — monitor mode never rides a re-serialization.
        return data, (json.dumps(out_doc, ensure_ascii=False) + "\n") if changed else line

    # -- B2: tool-integrity fingerprints ----------------------------------

    def _process_notification(self, doc: dict, line: str) -> tuple[dict | None, str | None]:
        """Scan server-originated notifications (no id) in monitor/enforce.

        Since C3 every notification carrying string values is scanned like any
        other agent-readable text (e.g. logging data); enforce drops a BLOCKed
        notification and masks REDACT/secrets in place.

        notifications/tools/list_changed keeps its B2 note — the rug-pull's
        opening move: the server announces its tool list changed. We never
        re-list on our own (that would change protocol behavior), but the
        event is flagged here and the NEXT listing is fingerprint-compared
        unconditionally, so the redefinition cannot hide behind it.
        """
        method = doc.get("method")
        data, out = self._process_unsolicited(doc, line, "notification")
        if method != "notifications/tools/list_changed":
            return data, out
        if data is None:
            data = {"action": ALLOW}
        data["notification"] = method
        data["note"] = ("server signaled a tool-list change; next tools/list "
                        "response is fingerprint-compared (B2)")
        print(
            "[agentshield] tool-integrity: server sent tools/list_changed "
            f"(mode={self.mode}) — next listing will be fingerprint-compared",
            file=sys.stderr,
        )
        return data, out

    # -- teardown ----------------------------------------------------------

    def _shutdown(self) -> None:
        if self._shutting_down.is_set():
            return
        self._shutting_down.set()
        # C1: an unanswered request batch is dropped, never partially emitted;
        # its local replies were held for a combined array that cannot complete.
        pending = list(self._pending_batches.values())
        self._pending_batches.clear()
        self._id_batch.clear()
        self._outbox.clear()
        if pending:
            rec = self.recorder
            temporary = None
            if rec is None:
                # Unit-level Proxy without run(): still leave the shutdown
                # record in the configured trace file.
                temporary = TraceRecorder(self.trace_path, mask_secrets=self.mask_secrets)
                rec = temporary
            try:
                for batch in pending:
                    rec.batch_incomplete(batch.id, list(batch.awaited.values()))
            finally:
                if temporary is not None:
                    temporary.close()
        child = self._child
        if child is None or child.poll() is not None:
            return
        try:
            if child.stdin and not child.stdin.closed:
                child.stdin.close()  # EOF: the polite stop signal for a stdio server
        except (OSError, ValueError):
            pass
        try:
            child.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            print("[agentshield] child ignored stdin EOF — killing", file=sys.stderr)
            child.kill()
            try:
                child.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    def _bump_frames(self) -> None:
        with self._frames_lock:
            self._frames += 1

    def _frame_count(self) -> int:
        with self._frames_lock:
            return self._frames
