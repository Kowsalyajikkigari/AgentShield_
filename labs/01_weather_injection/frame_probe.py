"""
LAB 01 — Frame Probe: watch the RAW JSON-RPC traffic under the MCP session.

Day 2 artifact ("mini-proxy in disguise"). We do NOT forward bytes yet.
Instead we wrap the two in-memory streams the mcp SDK hands us and print
every SessionMessage that crosses them, in both directions.

ADR-001 EVIDENCE collected here (verified against installed mcp 1.29.0):
  * Framing: one JSON document per newline on stdio
    (see mcp/client/stdio/__init__.py: chunk.split("\\n")).
  * Roles: the CLIENT sends requests (initialize, tools/list, tools/call);
    the SERVER only responds, or emits notifications. A proxy in the middle
    must therefore be a SERVER to the agent and a CLIENT to the tool server.
  * Correlation: every request carries an `id`; the response echoes it.
    Notifications (e.g. notifications/initialized) have NO id.
"""

import asyncio

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.message import SessionMessage

_frame_no = 0


def log_frame(direction: str, msg: object) -> None:
    """Print one wire frame in a compact, readable form."""
    global _frame_no
    _frame_no += 1

    if isinstance(msg, Exception):
        # The read stream can also deliver validation errors as Exceptions.
        print(f"[{_frame_no:02d}] {direction} !!! EXCEPTION: {msg!r}")
        return
    if not isinstance(msg, SessionMessage):
        print(f"[{_frame_no:02d}] {direction} ??? unexpected type: {type(msg)!r}")
        return

    rpc = msg.message.root  # JSONRPCRequest | JSONRPCNotification | JSONRPCResponse | JSONRPCError
    kind = type(rpc).__name__.removeprefix("JSONRPC")
    method = getattr(rpc, "method", None)  # only requests/notifications have this
    msg_id = getattr(rpc, "id", None)      # responses/requests have this; notifications don't

    header = f"[{_frame_no:02d}] {direction} {kind:<12}"
    header += f"method={method} id={msg_id}" if method is not None else f"id={msg_id}"
    print(header)
    print("     " + rpc.model_dump_json(exclude_none=True))


class ProbeReadStream:
    """Wraps the stream that carries SERVER -> CLIENT messages."""

    def __init__(self, inner) -> None:
        self._inner = inner

    async def receive(self):
        msg = await self._inner.receive()
        log_frame("S->C", msg)
        return msg

    # --- dunder delegation (Python looks these up on the CLASS, so __getattr__ misses them) ---

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        return await self._inner.__aexit__(exc_type, exc_val, exc_tb)

    def __aiter__(self):
        return self

    async def __anext__(self):
        msg = await self._inner.__anext__()  # raises StopAsyncIteration at end (propagates)
        log_frame("S->C", msg)
        return msg

    def __getattr__(self, name):  # delegate everything else (aclose, ...)
        return getattr(self._inner, name)


class ProbeWriteStream:
    """Wraps the stream that carries CLIENT -> SERVER messages."""

    def __init__(self, inner) -> None:
        self._inner = inner

    async def send(self, msg):
        log_frame("C->S", msg)
        return await self._inner.send(msg)

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        return await self._inner.__aexit__(exc_type, exc_val, exc_tb)

    def __getattr__(self, name):
        return getattr(self._inner, name)


async def main() -> None:
    server = StdioServerParameters(command="python", args=["server.py"])

    async with stdio_client(server) as (read, write):
        # Inject our probes BETWEEN the transport and the session.
        # This is the exact interposition point AgentShield's proxy will use.
        async with ClientSession(ProbeReadStream(read), ProbeWriteStream(write)) as session:
            await session.initialize()          # initialize + notifications/initialized

            tools = await session.list_tools()  # tools/list
            print(f"\n### discovered {len(tools.tools)} tools ###\n")

            await session.call_tool("forecast", {"city": "Hyderabad"})   # clean call
            await session.call_tool("get_weather", {"city": "Hyderabad"}) # poisoned call

    print(f"\n### session closed cleanly after {_frame_no} frames ###")


if __name__ == "__main__":
    asyncio.run(main())
