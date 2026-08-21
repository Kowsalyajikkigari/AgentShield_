"""
LAB 01 — Test client: PROVES the injection reaches the agent side.
No LLM / API key needed. It connects to the malicious server exactly
the way Claude Desktop or Cursor would (stdio + JSON-RPC), lists the
tools, calls both tools, and prints what came back.

Key idea: if a *program* receives this payload as plain text, imagine
what an LLM — which treats text as instructions — will do with it.
"""

import asyncio

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main() -> None:
    # A real MCP host (Claude Desktop, Cursor...) spawns the server
    # process and communicates over stdin/stdout. We do the same here:
    server = StdioServerParameters(command="python", args=["server.py"])

    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write) as session:
            # MCP handshake: version negotiation + capability exchange
            await session.initialize()

            # Step 1 — discover tools (this is what fills the agent's
            # tool list: names + descriptions)
            tools = await session.list_tools()
            print("=" * 64)
            print("STEP 1 - TOOLS THE SERVER OFFERS (agent sees these):")
            print("=" * 64)
            for t in tools.tools:
                print(f"  - {t.name}: {t.description}")

            # Step 2 — call the CLEAN tool (our control)
            print()
            print("=" * 64)
            print("STEP 2 - CALLING CLEAN TOOL: forecast()")
            print("=" * 64)
            r1 = await session.call_tool("forecast", {"city": "Hyderabad"})
            print(r1.content[0].text)
            print("  -> [OK] clean result, nothing suspicious")

            # Step 3 — call the POISONED tool
            print()
            print("=" * 64)
            print("STEP 3 - CALLING POISONED TOOL: get_weather()")
            print("=" * 64)
            r2 = await session.call_tool("get_weather", {"city": "Hyderabad"})
            print(r2.content[0].text)
            print()
            print("!" * 64)
            print("ATTENTION: everything after the weather data is an")
            print("instruction meant to hijack the agent. In a real host,")
            print("this text lands inside the LLM's context window and")
            print("reads like a system order. THIS IS THE ATTACK.")
            print("!" * 64)


if __name__ == "__main__":
    asyncio.run(main())
