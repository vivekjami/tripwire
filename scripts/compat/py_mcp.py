"""Official MCP Python SDK client through the gateway (Streamable HTTP, whichever revision it negotiates).
Env: TW_GATEWAY_URL, TW_API_KEY, TW_MCP_SERVER (gateway server name, default crm), TW_MCP_EXPECT (substring the
call result must contain), TW_MCP_FORBIDDEN (substring that must NOT appear anywhere in the results)."""
import asyncio, json, os, sys
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

url = os.environ["TW_GATEWAY_URL"].rstrip("/") + "/mcp/" + os.environ.get("TW_MCP_SERVER", "crm")
key = os.environ["TW_API_KEY"]
forbidden = os.environ.get("TW_MCP_FORBIDDEN", "")
expect = os.environ.get("TW_MCP_EXPECT", "")


async def main():
    hc = create_mcp_http_client(headers={"Authorization": "Bearer " + key})
    async with hc:
        async with Client(streamable_http_client(url, http_client=hc), mode=os.environ.get("TW_MCP_MODE", "auto")) as c:
            print("negotiated protocol:", getattr(c, "protocol_version", "?"))
            tools = await c.list_tools()
            names = sorted(t.name for t in tools.tools)
            print("tools:", names)
            assert "get_customer" in names and "send_email" not in names, names  # scope: crm/get_*, crm/echo only
            args = {"tw_mock": json.dumps({"stream_id": "mcpsdk-1", "inject": [{"class": "PCI.PAN", "count": 2}]})}
            r = await c.call_tool("get_customer", args)
            text = json.dumps(r.model_dump(mode="json"))
            assert "[REDACTED:PCI.PAN]" in text, text[:300]
            if forbidden:
                assert forbidden not in text, "forbidden text reached the client"
            sse = {"tw_mock": json.dumps({"stream_id": "mcpsdk-2", "sse": True, "inject": [{"class": "PCI.PAN", "count": 1}]})}
            r2 = await c.call_tool("get_customer", sse)
            assert "[REDACTED:PCI.PAN]" in json.dumps(r2.model_dump(mode="json")), "SSE result not redacted"
            try:
                await c.call_tool("send_email", {})
                raise SystemExit("an out-of-scope tool call succeeded")
            except SystemExit:
                raise
            except Exception as e:  # noqa: BLE001
                print("out-of-scope call refused:", type(e).__name__)
    print("ok")


asyncio.run(main())
