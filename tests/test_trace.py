"""Unit tests for the JSONL trace recorder."""

import json

from agentshield.recorder.trace import TraceRecorder, _describe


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
