"""Unit tests for the JSONL trace recorder."""

import json

from agentshield.recorder.trace import TraceRecorder, _describe

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GH_TOKEN = "ghp_" + "a" * 36


class TestDescribe:
    def test_request(self):
        out = _describe('{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
        assert out["type"] == "request"
        assert out["id"] == 1
        assert out["method"] == "tools/list"

    def test_notification_has_no_id(self):
        out = _describe('{"jsonrpc":"2.0","method":"notifications/initialized"}')
        assert out["type"] == "notification"
        assert "id" not in out

    def test_response(self):
        out = _describe('{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}')
        assert out["type"] == "response"
        assert out["id"] == 2

    def test_error_response_code_extracted(self):
        out = _describe('{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"nope"}}')
        assert out["type"] == "response"
        assert out["error_code"] == -32601

    def test_malformed_json_still_described(self):
        assert _describe("not json at all") == {"type": "malformed"}

    def test_non_object_json(self):
        assert _describe("[1,2,3]") == {"type": "malformed"}


class TestTraceRecorder:
    def test_writes_jsonl_with_metadata(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path))
        rec.session_start(argv=["python", "server.py"], pid=42)
        rec.frame("C2S", '{"jsonrpc":"2.0","id":0,"method":"initialize"}\n')
        rec.frame("S2C", "garbage line\n")
        rec.session_end(exit_code=0, frames=2)
        rec.close()

        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert records[0]["event"] == "session_start"
        assert records[0]["pid"] == 42
        assert records[1]["dir"] == "C2S"
        assert records[1]["type"] == "request"
        assert records[1]["method"] == "initialize"
        assert records[2]["type"] == "malformed"
        assert records[2]["raw"] == "garbage line"
        assert records[3]["event"] == "session_end"
        assert records[3]["frames"] == 2
        # every record carries a UTC timestamp
        assert all(r["ts"].endswith("Z") or "+00:00" in r["ts"] for r in records)


class TestTraceAppend:
    """A5: the trace is an audit log — an existing trace file is NEVER truncated."""

    def test_existing_trace_is_appended_never_overwritten(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        old = {"event": "session_start", "argv": ["old-server"], "pid": 1}
        path.write_text(json.dumps(old) + "\n", encoding="utf-8")
        rec = TraceRecorder(str(path))
        rec.session_start(argv=["new-server"], pid=2)
        rec.frame("S2C", '{"jsonrpc":"2.0","id":1,"result":{}}\n')
        rec.close()
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert records[0]["argv"] == ["old-server"], "prior audit records must survive"
        assert records[1]["argv"] == ["new-server"]
        assert records[2]["id"] == 1

    def test_two_sessions_same_path_both_preserved(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        for pid in (1, 2):
            rec = TraceRecorder(str(path))
            rec.session_start(argv=["server"], pid=pid)
            rec.session_end(exit_code=0, frames=0)
            rec.close()
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        starts = [r for r in records if r.get("event") == "session_start"]
        ends = [r for r in records if r.get("event") == "session_end"]
        assert [r["pid"] for r in starts] == [1, 2]
        assert len(ends) == 2


class TestMaskSecrets:
    """R-4 opt-in at-rest masking: default stays verbatim (ADR-001),
    --mask-secrets masks secrets everywhere they hide in a record —
    raw frames, forwarded rewrites, and redaction-verdict snippets —
    while every line remains valid JSON and the session is marked."""

    def test_default_recorder_keeps_secrets_verbatim(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path))
        rec.frame("S2C", f'{{"result":"key = {AWS_KEY}"}}\n')
        rec.close()
        content = path.read_text(encoding="utf-8")
        assert AWS_KEY in content  # the ADR-001 invariant, pinned

    def test_masked_trace_is_marked_and_still_valid_json(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path), mask_secrets=True)
        rec.session_start(argv=["python", "server.py"], pid=7)
        rec.close()
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert records[0]["mask_secrets"] is True  # a masked trace declares itself

    def test_mask_secrets_masks_raw_frame(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path), mask_secrets=True)
        rec.frame("S2C", f'{{"result":"token {GH_TOKEN} rotated"}}\n')
        rec.close()
        line = path.read_text(encoding="utf-8").splitlines()[0]
        record = json.loads(line)  # masking must never break JSON validity
        assert GH_TOKEN not in line
        assert "[REDACTED]" in record["raw"]

    def test_mask_secrets_covers_verdict_snippets_and_forwarded(self, tmp_path):
        # secrets leak into traces via THREE spots; the serialized-line pass
        # must cover them all in one go
        verdict = {
            "action": "ALLOW",
            "hits": [],
            "redactions": [
                {"rule": "secret-github-token", "snippet": f"token {GH_TOKEN} rotated"}
            ],
        }
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path), mask_secrets=True)
        rec.frame("S2C", f"clean raw but {AWS_KEY} in verdict\n", verdict=verdict,
                  forwarded=f"rewritten with {AWS_KEY}\n")
        rec.close()
        content = path.read_text(encoding="utf-8")
        assert AWS_KEY not in content and GH_TOKEN not in content
        assert "[REDACTED]" in content
        json.loads(content.splitlines()[0])  # still valid JSON

    def test_mask_secrets_covers_truncated_fragments(self, tmp_path):
        # regression: verdict snippets truncate at 120 chars and can cut a
        # token in half — ghp_ + 11 chars no longer matches the strict {36,}
        # pattern and leaked a near-complete prefix. The fragment tier
        # (at-rest only) must catch it.
        fragment = "ghp_" + "a" * 11
        verdict = {
            "action": "ALLOW",
            "hits": [],
            "redactions": [{"rule": "secret-github-token", "snippet": f"token {fragment}"}],
        }
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path), mask_secrets=True)
        rec.frame("S2C", "clean\n", verdict=verdict)
        rec.close()
        content = path.read_text(encoding="utf-8")
        assert fragment not in content
        assert "[REDACTED]" in content

    def test_clean_frames_untouched_by_masking(self, tmp_path):
        path = tmp_path / "trace.jsonl"
        rec = TraceRecorder(str(path), mask_secrets=True)
        rec.frame("C2S", '{"method":"tools/list","id":1}\n')
        rec.close()
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        assert record["raw"] == '{"method":"tools/list","id":1}'
