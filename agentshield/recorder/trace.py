"""JSONL session trace — feature #5 (recording), born early with the proxy.

One JSON object per line, flushed per line so the file can be tailed while
a session is live. Format (M1):

    {"ts": ..., "event": "session_start", "argv": [...], "pid": 12345}
    {"ts": ..., "dir": "C2S", "type": "request", "id": 1,
     "method": "tools/list", "raw": "..."}
    {"ts": ..., "dir": "S2C", "type": "response", "id": 2, "raw": "...",
     "verdict": {"action": "BLOCK", "engine": "rules-v1", "hits": [...]}}
    {"ts": ..., "event": "session_end", "exit_code": 0, "frames": 9}

"verdict" appears only in monitor mode (M2), only on tools/call responses.

The JSON-RPC metadata (type / id / method) is extracted best-effort for
quick scanning — a line that is not valid JSON is still recorded, marked
"type": "malformed".

Bytes policy (ADR-001, M1 form): no frame is ever dropped. Content is
preserved verbatim for conformant peers — MCP mandates UTF-8 on stdio.
Invalid UTF-8 arriving at the proxy is decoded with errors="replace"
(U+FFFD), so a non-conformant client would see replacement chars, not a
crash; newline normalization (\r\n -> \n) may occur. Byte-exact
forwarding is a possible future hardening, not an M1 promise.

At-rest masking (threat-model R-4, M8): by explicit operator choice
(`--mask-secrets`), the recorder masks the four secret patterns across
the SERIALIZED record — raw frames, forwarded rewrites, and the context
snippets of redaction verdicts all get covered by one pass — and the
session_start record is marked `"mask_secrets": true` so a masked trace
can never masquerade as a verbatim one. The default remains verbatim:
the ADR-001 audit invariant is only ever relaxed by explicit choice.

Append-only audit (review A5, Dec 24): the trace file is opened in append
mode, never "w" — an existing trace is never truncated. A path collision
(two sessions pointed at the same `--trace`, or a default name reused)
adds a second session_start/session_end pair instead of destroying the
first session's evidence.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone

from ..redaction.patterns import mask_secret_spans


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _describe(raw: str) -> dict:
    """Best-effort JSON-RPC fields for quick scanning. Never raises."""
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return {"type": "malformed"}
    except (json.JSONDecodeError, ValueError, RecursionError):
        return {"type": "malformed"}

    out: dict = {}
    if "method" in doc:
        out["method"] = doc["method"]
        if "id" in doc:
            out["type"] = "request"
            out["id"] = doc["id"]
        else:
            out["type"] = "notification"  # JSON-RPC: notifications carry NO id (ADR-001)
    elif "id" in doc:
        out["type"] = "response"
        out["id"] = doc.get("id")
        error = doc.get("error")
        if error is not None:
            out["error_code"] = error.get("code") if isinstance(error, dict) else error
    else:
        out["type"] = "unknown"
    return out


class TraceRecorder:
    """Thread-safe JSONL trace writer."""

    def __init__(self, path: str, mask_secrets: bool = False) -> None:
        self._path = path
        self._mask_secrets = mask_secrets
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        # A5: append — a trace is audit evidence; never truncate an existing one.
        self._fh = open(path, "a", encoding="utf-8", newline="\n")

    @property
    def path(self) -> str:
        return self._path

    def session_start(self, argv: list[str], pid: int | None) -> None:
        record: dict = {
            "ts": _now_iso(),
            "event": "session_start",
            "argv": argv,
            "pid": pid,
        }
        if self._mask_secrets:
            record["mask_secrets"] = True  # contract: raw fields may be masked
        self._emit(record)

    def session_end(self, exit_code: int | None, frames: int) -> None:
        self._emit(
            {
                "ts": _now_iso(),
                "event": "session_end",
                "exit_code": exit_code,
                "frames": frames,
            }
        )

    def frame(self, direction: str, raw: str, verdict: dict | None = None,
              forwarded: str | None = None, raw_chars: int | None = None) -> None:
        record: dict = {"ts": _now_iso(), "dir": direction}
        record.update(_describe(raw))
        record["raw"] = raw.rstrip("\r\n")
        if raw_chars is not None:
            # A4: an over-long frame is never buffered whole; the record keeps
            # the bounded prefix and declares it, plus the full length.
            record["raw_truncated"] = True
            record["raw_chars"] = raw_chars
        if verdict is not None:
            record["verdict"] = verdict
            if isinstance(verdict, dict) and "batch" in verdict:
                # C1: a response held for a pending request batch names it.
                record["batch"] = verdict["batch"]
        if forwarded is not None:
            # enforce mode rewrote the frame; "raw" stays the ORIGINAL
            # bytes (ADR-001) and "forwarded" is what the agent received.
            record["forwarded"] = forwarded.rstrip("\r\n")
        self._emit(record)

    def batch_reply(self, raw: str, batch: int) -> None:
        """C1: the ONE combined response array the agent received for a batch."""
        self._emit({
            "ts": _now_iso(),
            "dir": "S2C",
            "type": "batch-reply",
            "batch": batch,
            "raw": raw.rstrip("\r\n"),
        })

    def batch_incomplete(self, batch: int, awaited: list) -> None:
        """C1: shutdown dropped a request batch that was never fully answered."""
        self._emit({
            "ts": _now_iso(),
            "type": "batch-incomplete",
            "batch": batch,
            "awaited": awaited,
        })

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()

    def _emit(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False)
        if self._mask_secrets:
            # One pass over the serialized line covers every hiding spot:
            # raw, forwarded, and verdict redaction snippets. The secret
            # patterns match JSON-safe chars only, so the line stays valid
            # JSON after replacement.
            line = mask_secret_spans(line)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
