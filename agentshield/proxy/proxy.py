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
from typing import Any, Sequence

from ..detection.scanner import (
    ALLOW,
    BLOCK,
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


def _payload_leaves(doc: dict) -> list[_Leaf]:
    """Every string VALUE in the response payload, document order.

    The payload is `result`, or `error` when the frame carries one instead (an
    error response has no result — which is exactly why it used to slip by).
    Keys are addresses, never leaves: cited by name when plain identifiers and
    by position otherwise, so an address can never echo a hostile key.
    The walk is iterative: a hostile 10,000-deep array must not cost us a
    RecursionError.
    """
    if "result" in doc:
        root, path = doc["result"], "result"
    elif "error" in doc:
        root, path = doc["error"], "error"
    else:
        return []
    out: list[_Leaf] = []
    # (node, path, container, key, is_content_text) — popped in document order
    stack: list[tuple[Any, str, Any, Any, bool]] = [(root, path, None, None, False)]
    while stack:
        node, npath, container, key, is_content_text = stack.pop()
        if isinstance(node, str):
            where = npath if len(npath) <= _WHERE_MAX else npath[: _WHERE_MAX - 1] + "…"
            out.append(_Leaf(where, container, key, node, is_content_text))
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
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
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
        self._pending_calls: set[tuple[str, object]] = set()
        # ids of in-flight tools/list requests (B1 defense): responses carry
        # tool DESCRIPTIONS — agent-readable text that must be scanned too.
        self._pending_listings: set[tuple[str, object]] = set()
        # B2 tool-integrity: fingerprint of each tool seen in a listing
        # (name -> digest of description+schema). A mid-session CHANGE is
        # the rug-pull: the user approved the original, not the new one.
        self._tool_fingerprints: dict[str, str] = {}
        # tools quarantined in enforce mode after a redefinition — a call
        # to one is BLOCKED request-side for the rest of the session.
        self._quarantined_tools: set[str] = set()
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
            for line in sys.stdin:
                verdict, block_line = self._inspect_request(line)
                if self.recorder:
                    self.recorder.frame("C2S", line, verdict=verdict)
                self._bump_frames()
                if block_line is not None:
                    # Policy BLOCK (enforce mode): the request NEVER reaches
                    # the child; the agent gets a protocol-correct tool error.
                    with self._stdout_lock:
                        sys.stdout.write(block_line)
                        sys.stdout.flush()
                    continue
                self._note_tool_call(line)
                if not self._shutting_down.is_set():
                    assert child.stdin is not None
                    child.stdin.write(line)
                    child.stdin.flush()
        except (ValueError, OSError):
            pass  # streams close during shutdown — expected, not an error
        finally:
            self._shutdown()

    def _pump_s2c(self, child: subprocess.Popen[str]) -> None:
        """Server -> agent. Our stdout carries protocol lines ONLY."""
        try:
            assert child.stdout is not None
            for line in child.stdout:
                verdict, out_line = self._process_response(line)
                forwarded = out_line if out_line != line else None
                if self.recorder:
                    self.recorder.frame("S2C", line, verdict=verdict, forwarded=forwarded)
                self._bump_frames()
                with self._stdout_lock:
                    sys.stdout.write(out_line)  # enforce may rewrite; trace keeps the original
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
            for line in child.stderr:
                sys.stderr.write(line)
                sys.stderr.flush()
        except (ValueError, OSError):
            pass

    # -- monitor-mode scanning (M2) ----------------------------------------

    # -- request-side policy (M3) -------------------------------------------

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
        except (json.JSONDecodeError, ValueError):
            return None, None
        if not isinstance(doc, dict) or doc.get("method") != "tools/call":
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
        M1 keeps its zero-added-work promise.
        """
        if self.mode == "passthrough":
            return
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            return
        if not isinstance(doc, dict) or "id" not in doc:
            return
        method = doc.get("method")
        if method == "tools/call":
            self._pending_calls.add(_id_key(doc["id"]))
        elif method == "tools/list":
            self._pending_listings.add(_id_key(doc["id"]))

    def _scan_response(self, line: str) -> dict | None:
        """Scan a tools/call response, verdict only (kept for tests/readers)."""
        data, _out = self._process_response(line)
        return data

    def _process_response(self, line: str) -> tuple[dict | None, str]:
        """Scan a tracked tools/call response; decide what to forward.

        Returns (verdict_json_or_None, line_to_forward).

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
        except (json.JSONDecodeError, ValueError):
            return None, line
        if not isinstance(doc, dict):
            return None, line
        rid = doc.get("id")
        if rid is None:
            return self._process_notification(doc, line)
        # Correlate through a hashable key, never the raw (attacker-chosen) id:
        # a list/dict id must not crash the lookup, and `true` must not alias 1.
        key = _id_key(rid)
        if key in self._pending_listings:
            self._pending_listings.discard(key)
            return self._process_tools_list(doc, line)
        if key not in self._pending_calls:
            return None, line
        self._pending_calls.discard(key)
        return self._process_tool_result(doc, line)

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

    def _process_notification(self, doc: dict, line: str) -> tuple[dict | None, str]:
        """Note server-originated notifications (no id) in monitor/enforce.

        The one that matters is notifications/tools/list_changed — the
        rug-pull's opening move: the server announces its tool list
        changed. We never re-list on our own (that would change protocol
        behavior), but the event is flagged here and the NEXT listing is
        fingerprint-compared unconditionally, so the redefinition cannot
        hide behind the notification going unseen.
        """
        method = doc.get("method")
        if method != "notifications/tools/list_changed":
            return None, line
        data = {
            "action": ALLOW,
            "notification": method,
            "note": "server signaled a tool-list change; next tools/list "
                    "response is fingerprint-compared (B2)",
        }
        print(
            "[agentshield] tool-integrity: server sent tools/list_changed "
            f"(mode={self.mode}) — next listing will be fingerprint-compared",
            file=sys.stderr,
        )
        return data, line

    # -- teardown ----------------------------------------------------------

    def _shutdown(self) -> None:
        if self._shutting_down.is_set():
            return
        self._shutting_down.set()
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
