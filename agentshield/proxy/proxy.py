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
mask flagged spans. The trace always keeps the ORIGINAL bytes; the
rewritten line rides in "forwarded".
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone

from ..detection.scanner import ALLOW, BLOCK, REDACT, Verdict, scan
from ..redaction import apply_redactions
from ..recorder.trace import TraceRecorder

DEFAULT_TRACE_DIR = "traces"


def _synthetic_block(rid: object, hits: list[dict]) -> str:
    """Build a protocol-correct MCP tool error replacing a BLOCKED frame.

    isError=True is how MCP tools report failure — the agent sees a
    natural tool error naming the detection rules, and NEVER sees the
    withheld payload. Prevention, not notification.
    """
    rules = ", ".join(dict.fromkeys(h["rule"] for h in hits)) or "injection"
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


class Proxy:
    """stdio proxy: the agent's 'server' is us; the real server is our child."""

    def __init__(
        self,
        server_cmd: list[str],
        mode: str = "passthrough",
        trace_path: str | None = None,
    ) -> None:
        if not server_cmd:
            raise ValueError("server_cmd must not be empty")
        self.server_cmd = server_cmd
        self.mode = mode
        if trace_path is None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            trace_path = os.path.join(DEFAULT_TRACE_DIR, f"session-{stamp}.jsonl")
        self.trace_path = trace_path

        self._child: subprocess.Popen[str] | None = None
        self._shutting_down = threading.Event()
        self._frames = 0
        self._frames_lock = threading.Lock()
        # ids of in-flight tools/call requests (monitor mode) so the matching
        # S2C response can be scanned. Set add/discard from the two pump
        # threads are single C-level ops under the GIL — atomic enough here.
        self._pending_calls: set = set()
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

        recorder = TraceRecorder(self.trace_path)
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
            f"mode={self.mode} trace={self.trace_path}",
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
                if self.recorder:
                    self.recorder.frame("C2S", line)
                self._note_tool_call(line)
                self._bump_frames()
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
                sys.stdout.write(out_line)  # enforce may rewrite; trace keeps the original
                sys.stdout.flush()
        except (ValueError, OSError):
            pass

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

    def _note_tool_call(self, line: str) -> None:
        """Remember tools/call request ids so responses can be scanned.

        Cheap best-effort parse; skipped entirely in passthrough mode so
        M1 keeps its zero-added-work promise.
        """
        if self.mode == "passthrough":
            return
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            return
        if isinstance(doc, dict) and doc.get("method") == "tools/call" and "id" in doc:
            self._pending_calls.add(doc["id"])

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
        if rid is None or rid not in self._pending_calls:
            return None, line
        self._pending_calls.discard(rid)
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
