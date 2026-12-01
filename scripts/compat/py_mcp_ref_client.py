"""The official MCP Python SDK client -> Tripwire -> the official MCP Python SDK server.
Env: TW_GATEWAY_URL, TW_API_KEY, TW_MCP_MODE (auto = 2026-07-28, legacy = 2025-11-25).
Prints 'case: result' lines; exit status 0 only if every case passes."""
import asyncio, json, os, sys

import mcp.types as types
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

url = os.environ["TW_GATEWAY_URL"].rstrip("/") + "/mcp/crm"
key = os.environ["TW_API_KEY"]
mode = os.environ.get("TW_MCP_MODE", "auto")
legacy = mode == "legacy"
failed: list[str] = []
progress: list[str] = []
asked: list[str] = []


def dump(obj) -> str:
    return json.dumps(obj.model_dump(mode="json"), ensure_ascii=False)


def clean(text: str):
    assert "4111 1111" not in text and "4111111111111111" not in text, f"card reached the client: {text[:300]}"


async def case(name, coro):
    try:
        await asyncio.wait_for(coro, 20)
        print(f"{name}: PASS")
    except Exception as e:  # noqa: BLE001 - report every failure
        failed.append(name)
        print(f"{name}: FAIL ({type(e).__name__}: {str(e)[:300]})")


async def on_elicit(context, params):
    asked.append(params.message)
    return types.ElicitResult(action="accept", content={"card": "5555 5555 5555 4444"})


async def on_progress(p, total, message):
    progress.append(message or "")


async def main():
    hc = create_mcp_http_client(headers={"Authorization": "Bearer " + key})
    async with hc:
        async with Client(streamable_http_client(url, http_client=hc), mode=mode, elicitation_callback=on_elicit, raise_exceptions=False) as c:
            print(f"negotiated protocol: {c.protocol_version}")

            async def tools():
                names = sorted(t.name for t in (await c.list_tools()).tools)
                assert names == ["ask", "echo", "get_customer", "slow_report"], names

            async def structured():
                text = dump(await c.call_tool("get_customer", {}))
                clean(text)
                assert "123-45-6789" not in text, text
                assert "[REDACTED:PCI.PAN]" in text and "[REDACTED:GOV.US_SSN]" in text, text
                r = await c.call_tool("get_customer", {})
                # the declared output schema still holds: the redacted number is 0, the string a label
                assert r.structured_content["cardNumber"] == 0 and r.structured_content["visits"] == 12, r.structured_content
                assert r.structured_content["ssn"] == "[REDACTED:GOV.US_SSN]", r.structured_content

            async def arguments():
                r = dump(await c.call_tool("echo", {"data": {"card": 4111111111111111, "note": "card 5555 5555 5555 4444"}}))
                assert "5555 5555" not in r and "4111111111111111" not in r, "the server received a card number: " + r
                assert r.count("[REDACTED:PCI.PAN]") >= 2, r

            async def scope():
                try:
                    r = await c.call_tool("send_email", {"to": "x@example.org"})
                except Exception:
                    return
                assert r.is_error, "out-of-scope call succeeded: " + dump(r)

            async def resource():
                text = dump(await c.read_resource("crm://policy/refunds"))
                clean(text)
                assert "[REDACTED:PCI.PAN]" in text, text

            async def prompt():
                text = dump(await c.get_prompt("summary"))
                clean(text)
                assert "[REDACTED:PCI.PAN]" in text, text

            await case("tools/list filtered to scope", tools())
            await case("tool result redacted (text and structured numbers)", structured())
            await case("tool arguments redacted before the server (strings and numbers)", arguments())
            await case("out-of-scope tool refused", scope())
            await case("resources/read redacted", resource())
            await case("prompts/get redacted", prompt())

            if legacy:
                async def resumption():
                    r = dump(await c.call_tool("slow_report", {}, progress_callback=on_progress))
                    clean(r)
                    assert "report: card [REDACTED:PCI.PAN]" in r, r
                    clean(" ".join(progress))
                    assert any("still holding" in p for p in progress), f"progress sent while disconnected was not redelivered: {progress}"

                async def elicitation():
                    r = dump(await c.call_tool("ask", {}))
                    assert asked and "4111 1111" not in asked[0] and "[REDACTED:PCI.PAN]" in asked[0], f"user saw: {asked}"
                    assert "5555 5555" not in r and "[REDACTED:PCI.PAN]" in r, "the server received the card in the answer: " + r

                await case("resumption: connection closed mid-call, resumed with GET + Last-Event-ID", resumption())
                await case("server-to-client elicitation and the client's answer redacted", elicitation())


asyncio.run(main())
sys.exit(1 if failed else 0)
