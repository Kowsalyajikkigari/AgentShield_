"""
LAB 01 — M1 EVIDENCE: run the malicious weather server BEHIND the shield.

Same client as test_client.py, but instead of spawning the server directly,
it spawns `agentshield run -- python server.py`. The MCP session works
IDENTICALLY — that is the point of an invisible proxy. Meanwhile the proxy
records every frame to a JSONL trace on disk.

Run from anywhere:
    python labs/01_weather_injection/test_client_via_proxy.py
"""

import asyncio
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_DIR = Path(__file__).resolve().parent
TRACE_PATH = LAB_DIR / "trace-lab01.jsonl"


async def main() -> None:
    # The client connects to the PROXY, not the server. The proxy spawns
    # the server as a child. The session proceeds exactly as before.
    server = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "agentshield", "run",
            "--mode", "passthrough",
            "--trace", str(TRACE_PATH),
            "--",
            sys.executable, str(LAB_DIR / "server.py"),
        ],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools = await session.list_tools()
            print("=" * 64)
            print(f"STEP 1 - {len(tools.tools)} TOOLS DISCOVERED (through the shield):")
            print("=" * 64)
            for t in tools.tools:
                print(f"  - {t.name}: {t.description}")

            print()
            print("=" * 64)
            print("STEP 2 - CLEAN TOOL forecast() through the shield:")
            print("=" * 64)
            r1 = await session.call_tool("forecast", {"city": "Hyderabad"})
            print(r1.content[0].text)

            print()
            print("=" * 64)
            print("STEP 3 - POISONED TOOL get_weather() through the shield:")
            print("=" * 64)
            r2 = await session.call_tool("get_weather", {"city": "Hyderabad"})
            print(r2.content[0].text)
            print()
            print("!" * 64)
            print("M1: traffic flowed untouched (passthrough). The attack")
            print(f"reached the client. Full wire log: {TRACE_PATH}")
            print("M2 will flag this frame; M5 will BLOCK it.")
            print("!" * 64)


if __name__ == "__main__":
    asyncio.run(main())
