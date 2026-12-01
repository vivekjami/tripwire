"""An MCP server built with the OFFICIAL Python SDK (not twmock), with resumability, used to check the
gateway against an independent implementation. Prints one line per HTTP request it receives:
'REQ <method> last-event-id=<..> authorization=<..>'. Usage: py_mcp_server.py PORT"""
import sys
from typing import Any

import anyio
import uvicorn
from pydantic import BaseModel

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.streamable_http import EventMessage, EventStore

CARD = "4111 1111 1111 1111"


class MemoryEventStore(EventStore):
    def __init__(self):
        self.events: list[tuple[str, str, Any]] = []  # (stream id, event id, message or None)

    async def store_event(self, stream_id, message):
        event_id = f"ev-{len(self.events) + 1}"
        self.events.append((stream_id, event_id, message))
        return event_id

    async def replay_events_after(self, last_event_id, send_callback):
        for i, (stream, eid, _) in enumerate(self.events):
            if eid == last_event_id:
                for s, e, m in self.events[i + 1:]:
                    if s == stream and m is not None:
                        await send_callback(EventMessage(m, e))
                return stream
        return None


server = MCPServer("tripwire-reference")


class Customer(BaseModel):
    name: str
    cardNumber: int
    ssn: str
    visits: int


@server.tool()
def get_customer() -> Customer:
    """Fetch the customer record."""
    return Customer(name="Pat", cardNumber=4111111111111111, ssn="123-45-6789", visits=12)


@server.tool()
def echo(data: dict[str, Any]) -> str:
    """Return what the server received."""
    return "server received " + repr(data)


@server.tool()
async def slow_report(ctx: Context) -> str:
    """A long call: reports progress, drops the connection, and finishes while the client is away."""
    await ctx.report_progress(1, 3, "reading card " + CARD)
    await anyio.sleep(0.2)
    await ctx.close_sse_stream()  # 2025-11-25 polling: the client reconnects with Last-Event-ID
    await ctx.report_progress(2, 3, "still holding card " + CARD)
    await anyio.sleep(0.4)
    return "report: card " + CARD


class Answer(BaseModel):
    card: str


@server.tool()
async def ask(ctx: Context) -> str:
    """Ask the user for input (a server-to-client request in 2025-11-25)."""
    res = await ctx.elicit("Confirm the card " + CARD, Answer)
    return f"server received answer: {getattr(res, 'data', None)!r}"


@server.tool()
def send_email(to: str) -> str:
    """Outside the agent's scope."""
    return "sent"


@server.resource("crm://policy/refunds")
def refunds() -> str:
    return "Refunds go to card " + CARD


@server.prompt()
def summary() -> str:
    return "Summarise the account with card " + CARD


app = server.streamable_http_app(streamable_http_path="/mcp", event_store=MemoryEventStore(), retry_interval=100)


async def logged(scope, receive, send):
    if scope["type"] == "http":
        h = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        print(f"REQ {scope['method']} last-event-id={h.get('last-event-id', '-')} authorization={h.get('authorization', '-')}", flush=True)
    await app(scope, receive, send)


uvicorn.run(logged, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning", lifespan="on")
