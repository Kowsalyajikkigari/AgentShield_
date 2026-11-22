"""Command-line interface: `agentshield run -- <server command...>`.

From the agent's point of view THIS process is the MCP server. The real
server is spawned as our child — so every frame the agent and the server
exchange crosses this process, which is exactly where detection, policy
and redaction plug in (M2+).

Example:
    agentshield run --mode passthrough -- python server.py
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .proxy.proxy import Proxy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentshield",
        description="Security proxy between AI agents and MCP servers.",
    )
    parser.add_argument("--version", action="version", version=f"agentshield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser(
        "run",
        help="run an MCP server behind the shield",
        description="Spawn an MCP server as a child process and proxy all stdio traffic.",
    )
    run.add_argument(
        "--mode",
        choices=["passthrough", "monitor", "enforce"],
        default="passthrough",
        help=(
            "passthrough: forward untouched (default). "
            "monitor: scan + record verdicts (traffic untouched). "
            "enforce: BLOCK swaps the result for a tool error; REDACT masks flagged spans and secrets."
        ),
    )
    run.add_argument(
        "--trace",
        default=None,
        metavar="PATH",
        help="JSONL trace output path (default: traces/session-<timestamp>.jsonl)",
    )
    run.add_argument(
        "server_cmd",
        nargs=argparse.REMAINDER,
        metavar="-- <command...>",
        help="the MCP server command to run, after --",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "run":
        cmd = args.server_cmd
        # Defensive: argparse usually eats the "--" separator, but keep this
        # cheap safeguard so `run -- python server.py` can never literally
        # try to execute a program called "--".
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print(
                "agentshield run: no server command given\n"
                "usage: agentshield run -- python server.py",
                file=sys.stderr,
            )
            return 2
        return Proxy(server_cmd=cmd, mode=args.mode, trace_path=args.trace).run()

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
