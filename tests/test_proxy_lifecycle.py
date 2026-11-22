"""M1 acceptance (ROADMAP): Windows subprocess lifecycle failure paths.

These drive the REAL proxy as an OS subprocess — no MCP client — so they
exercise the exact code paths a live agent session would hit when things
go wrong:

  * kill-child:  the spawned server IGNORES stdin EOF (the proxy's polite
    stop signal) — the proxy must escalate to kill() and exit promptly
    instead of hanging forever.
  * crash-child: the server dies mid-session with a nonzero exit code —
    the proxy must propagate that exit code, still write session_end to
    the trace, and not hang.

Platform note: a killed child exits 1 on Windows (TerminateProcess) and
-9 on POSIX (SIGKILL), so assertions accept any nonzero code.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

KILL_HELPER = "import time; time.sleep(3600)\n"  # never reads stdin: ignores EOF
CRASH_HELPER = "import sys; sys.stdin.readline(); sys.exit(7)\n"


def _write_helper(tmp_path: Path, code: str) -> Path:
    helper = tmp_path / "helper.py"
    helper.write_text(code, encoding="utf-8")
    return helper


def _spawn_proxy(trace_path: Path, helper: Path) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [
            sys.executable, "-m", "agentshield", "run",
            "--trace", str(trace_path),
            "--", sys.executable, str(helper),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=str(REPO_ROOT),
    )


def _read_trace(trace_path: Path) -> list[dict]:
    return [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]


def _wait_or_fail(proc: subprocess.Popen, seconds: float, what: str) -> int:
    try:
        return proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        pytest.fail(f"proxy hung: {what} — did not exit within {seconds}s")


def test_child_that_ignores_eof_is_killed(tmp_path):
    helper = _write_helper(tmp_path, KILL_HELPER)
    trace = tmp_path / "trace.jsonl"
    proc = _spawn_proxy(trace, helper)
    try:
        proc.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n')
        proc.stdin.flush()
        start = time.monotonic()
        proc.stdin.close()  # the agent hangs up; child ignores the resulting EOF
        code = _wait_or_fail(proc, 20.0, "child ignored stdin EOF")
        elapsed = time.monotonic() - start

        assert code != 0  # killed child: 1 on Windows, -9 on POSIX
        assert elapsed < 15.0  # 3s grace + kill; a hang would blow the wait(20) above

        records = _read_trace(trace)
        assert records[-1]["event"] == "session_end"
        assert records[-1]["exit_code"] == code
        assert records[-1]["frames"] >= 1
    finally:
        if proc.poll() is None:
            proc.kill()


def test_child_crash_mid_session_propagates_exit_code(tmp_path):
    helper = _write_helper(tmp_path, CRASH_HELPER)
    trace = tmp_path / "trace.jsonl"
    proc = _spawn_proxy(trace, helper)
    try:
        proc.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n')
        proc.stdin.flush()
        proc.stdin.close()  # helper exits 7 after reading the forwarded line
        code = _wait_or_fail(proc, 20.0, "child crashed mid-session")

        assert code == 7

        records = _read_trace(trace)
        assert records[-1]["event"] == "session_end"
        assert records[-1]["exit_code"] == 7
        # the request forwarded before the crash was recorded (evidence survives)
        assert any(r.get("method") == "initialize" for r in records)
    finally:
        if proc.poll() is None:
            proc.kill()
