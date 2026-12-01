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

  * pump-failure:  the server->agent pump dies mid-session on an unexpected
    exception — the proxy must end the session (stdin EOF to the child) and
    exit, never hang while the agent waits for a response. This one case runs
    the real `Proxy` object in-process (so the failure can be injected
    deterministically) with a real child process.
"""

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agentshield.proxy.proxy import Proxy

REPO_ROOT = Path(__file__).resolve().parents[1]

KILL_HELPER = "import time; time.sleep(3600)\n"  # never reads stdin: ignores EOF
CRASH_HELPER = "import sys; sys.stdin.readline(); sys.exit(7)\n"
# A well-behaved server: emits one frame, then lives until it sees stdin EOF.
PUMP_HELPER = (
    "import sys\n"
    "sys.stdout.write('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\\n')\n"
    "sys.stdout.flush()\n"
    "for line in sys.stdin:\n"
    "    pass\n"
)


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


def test_s2c_pump_failure_ends_the_session_instead_of_hanging(tmp_path, monkeypatch):
    """A1 (review 2026-11-27): if the server->agent pump dies for ANY reason — here an
    unexpected exception while processing a frame — it must trigger _shutdown(), so the
    child gets stdin EOF and the session ends. Before the fix only the agent->server pump
    did this, so the main thread sat in child.wait() forever while the agent waited for a
    response that was never going to be forwarded."""
    helper = _write_helper(tmp_path, PUMP_HELPER)
    child = subprocess.Popen(
        [sys.executable, str(helper)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    proxy = Proxy([sys.executable, str(helper)], trace_path=str(tmp_path / "trace.jsonl"))
    proxy._child = child  # normally bound in run(); run() itself needs our real stdio

    def _boom(line: str) -> tuple[dict | None, str]:
        raise RuntimeError("simulated pump failure")

    monkeypatch.setattr(proxy, "_process_response", _boom)
    pump = threading.Thread(target=proxy._pump_s2c, args=(child,), name="server->agent", daemon=True)
    try:
        pump.start()
        pump.join(timeout=5.0)
        assert not pump.is_alive()  # the injected error did kill the pump thread
        assert proxy._shutting_down.is_set(), "S2C pump died without triggering _shutdown()"
        assert child.wait(timeout=10.0) == 0  # child saw stdin EOF and exited: no orphan
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5.0)
