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
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _describe(raw: str) -> dict:
    """Best-effort JSON-RPC fields for quick scanning. Never raises."""
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return {"type": "malformed"}
    except (json.JSONDecodeError, ValueError):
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

    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._fh = open(path, "w", encoding="utf-8", newline="\n")

    @property
    def path(self) -> str:
        return self._path

    def session_start(self, argv: list[str], pid: int | None) -> None:
        self._emit(
            {"ts": _now_iso(), "event": "session_start", "argv": argv, "pid": pid}
        )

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
              forwarded: str | None = None) -> None:
        record: dict = {"ts": _now_iso(), "dir": direction}
        record.update(_describe(raw))
        record["raw"] = raw.rstrip("\r\n")
        if verdict is not None:
            record["verdict"] = verdict
        if forwarded is not None:
            # enforce mode rewrote the frame; "raw" stays the ORIGINAL
            # bytes (ADR-001) and "forwarded" is what the agent received.
            record["forwarded"] = forwarded.rstrip("\r\n")
        self._emit(record)

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()

    def _emit(self, record: dict) -> None:
        with self._lock:
            self._fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._fh.flush()
