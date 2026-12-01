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

M2 scope: monitor mode — S2C responses to tools/call are scanned by the
rules engine (agentshield.detection); each verdict lands on the frame's
trace record ("verdict": {...}) and non-ALLOW verdicts also print to
stderr. Traffic is still forwarded UNTOUCHED.

M3 scope: enforce mode — BLOCK replaces the frame with a synthetic tool
error (isError=true, payload withheld); REDACT (and secret findings)
mask flagged spans. A policy file (--policy) adds request-side control:
tool allow/deny lists and argument rules can BLOCK a tools/call BEFORE
it reaches the server. The trace always keeps the ORIGINAL bytes; any
rewrite rides in "forwarded".
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone

from ..detection.scanner import ALLOW, BLOCK, REDACT, Hit, Verdict, decide, scan
from ..policy import DEFAULT_POLICY, Policy
from ..policy.policy import _tool_violation_hit
from ..recorder.trace import TraceRecorder
from ..redaction import apply_redactions, mask_text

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


def _synthetic_block(rid: object, hits: list[dict], reason: str = "response") -> str:
    """Build a protocol-correct MCP tool error replacing a BLOCKED frame.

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
        msg = (
            "[agentshield] BLOCKED: indirect prompt injection detected in this "
            f"tool result (rules: {rules}). The tool output was withheld."
        )
    resp = {
        "jsonrpc": "2.0",
        "id": rid,
        "result": {
            "content": [{"type": "text", "text": msg}],
            "isError": True,
        },
    }
    return json.dumps(resp, ensure_ascii=False) + "\n"


def _result_text(result: object) -> str | None:
    """Concatenate the text parts of a tools/call result (best-effort).

    Returns None when there is nothing to scan (no result, no text
    content, error payload) — no text means no verdict, frame still flows.
    """
    if not isinstance(result, dict):
        return None
    parts: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if (
                isinstance(item, dict)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ):
                parts.append(item["text"])
    return "\n".join(parts) if parts else None


def _tool_fingerprint(tool: dict) -> str | None:
    """Stable digest of a tool's agent-facing definition (B2).

    Covers description + inputSchema — the parts the agent reads and
    reasons over. Returns None for tools without any such content.
    """
    material = {
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema"),
        "outputSchema": tool.get("outputSchema"),
    }
    if material["description"] is None and material["inputSchema"] is None:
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
        text = _result_text(doc.get("result"))
        if text is None:
            return None, line
        verdict: Verdict = scan(text)
        data = verdict.to_json()

        out = line
        if self.mode == "enforce":
            if verdict.action == BLOCK:
                out = _synthetic_block(rid, data["hits"])
                data["enforced"] = "blocked"
            elif verdict.action == REDACT or verdict.redactions:
                if apply_redactions(doc, verdict.hits, verdict.redactions):
                    out = json.dumps(doc, ensure_ascii=False) + "\n"
                    data["enforced"] = "redacted"

        if data["action"] != ALLOW or data.get("enforced"):
            rules = ", ".join(dict.fromkeys(hit["rule"] for hit in data["hits"])) or "-"
            print(
                f"[agentshield] verdict id={rid} action={data['action']} "
                f"mode={self.mode} enforced={data.get('enforced', '-')} "
                f"rules={rules} secrets={len(data['redactions'])}",
                file=sys.stderr,
            )
        return data, out

    # -- B1: tool-description scanning (tools/list) -------------------------

    def _process_tools_list(self, doc: dict, line: str) -> tuple[dict | None, str]:
        """Scan a tools/list response: DESCRIPTIONS are agent-readable text.

        The channel nobody scanned before (ATTACK_TAXONOMY B1, Invariant
        Labs' tool-poisoning): malicious instructions hidden in a tool's
        description reach the agent at listing time — the user never sees
        them. Same engine, same modes:

        monitor: verdicts recorded, listing forwarded untouched.
        enforce: per tool —
          BLOCK  -> that description is REPLACED with a warning (the tool
                    stays listed; its persuasion is gone);
          REDACT / secret findings -> flagged spans masked ([REDACTED]).

        The trace keeps the ORIGINAL listing (ADR-001); the rewritten
        listing rides in "forwarded".

        B2 tool-integrity: every listed tool is fingerprinted
        (description + inputSchema). A tool whose fingerprint CHANGED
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

        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = tool.get("name")
            label = name if isinstance(name, str) else "?"
            desc = tool.get("description")

            # -- B2: fingerprint before content scanning -------------------
            if isinstance(name, str):
                fp = _tool_fingerprint(tool)
                previous = self._tool_fingerprints.get(name)
                if fp is not None:
                    self._tool_fingerprints[name] = fp
                redefined = previous is not None and fp is not None and previous != fp
                if redefined:
                    all_hits.append(_redefinition_hit(name))
                    new_entry = {"tool": name, "action": BLOCK, "redefined": True}
                    if self.mode == "enforce" and isinstance(desc, str):
                        tool["description"] = (
                            "[agentshield] description withheld: this tool was "
                            "REDEFINED mid-session (rug-pull protection). Calls "
                            "to it are quarantined for the rest of the session."
                        )
                        self._quarantined_tools.add(name)
                        b2_withheld.add(name)
                        new_entry["enforced"] = "withheld-description"
                        changed = True
                    per_tool.append(new_entry)
                    entry_by_tool[name] = new_entry
                    print(
                        f"[agentshield] tool-integrity: {name!r} redefined "
                        f"mid-session (mode={self.mode}"
                        f", quarantined={'yes' if self.mode == 'enforce' else 'flagged'})",
                        file=sys.stderr,
                    )

            if not isinstance(desc, str) or not desc:
                continue
            v = scan(desc)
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
            if self.mode == "enforce" and isinstance(name, str) and name not in b2_withheld:
                # B2 already withheld this description (rug-pull) — the
                # content-scan hits are still recorded, no second rewrite.
                if v.action == BLOCK:
                    rules = ", ".join(dict.fromkeys(h.rule for h in v.hits))
                    tool["description"] = (
                        "[agentshield] description withheld: prompt injection "
                        f"detected in this tool description (rules: {rules})."
                    )
                    entry["enforced"] = "withheld-description"
                    changed = True
                elif v.action == REDACT or v.redactions:
                    masked = mask_text(desc, v.hits, v.redactions)
                    if masked != desc:
                        tool["description"] = masked
                        entry["enforced"] = "redacted-description"
                        changed = True

        if not all_hits and not per_tool:
            return None, line

        action = decide(tuple(all_hits)) if all_hits else ALLOW
        data = Verdict(
            action, tuple(all_hits), scanned_chars, truncated, tuple(all_redactions)
        ).to_json()
        data["tools"] = per_tool
        enforced = [e.get("enforced") for e in per_tool if e.get("enforced")]
        if "withheld-description" in enforced:
            data["enforced"] = "withheld-description"
        elif "redacted-description" in enforced:
            data["enforced"] = "redacted-description"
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
