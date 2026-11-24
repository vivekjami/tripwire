"""Phase 2: the official OpenAI Python SDK against the gateway WITH redaction active.
Env: TW_GATEWAY_URL, TW_API_KEY, TW_EVENT_MODE (label only), TW_BLOCK=1 to run the block cases.
Exit status 0 only if every case passes. Prints one 'case: result' line per case."""
import json, os, re, sys
import openai
from openai import OpenAI

base, key = os.environ["TW_GATEWAY_URL"].rstrip("/") + "/v1", os.environ["TW_API_KEY"]
c = OpenAI(base_url=base, api_key=key, max_retries=0, timeout=30)
PAN = "4111 1111 1111 1111"
failed = []


def case(name, fn):
    try:
        fn()
        print(f"{name}: PASS")
    except Exception as e:  # noqa: BLE001 - report every failure
        failed.append(name)
        print(f"{name}: FAIL ({type(e).__name__}: {e})")


def spec(stream_id, chunk, cls="PCI.PAN"):
    return json.dumps({"stream_id": stream_id, "events": 30, "gap": "none", "chunk": chunk,
                       "inject": [{"class": cls, "count": 2}]})


def clean(text):
    assert not re.search(r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}", text), f"card digits in client text: {text!r}"
    assert "[REDACTED:PCI.PAN]" in text, f"no placeholder: {text!r}"


def chat_nonstream():
    r = c.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": "my card " + PAN}],
                                  metadata={"tw_mock": json.dumps({"stream_id": "py-ns", "inject": [{"class": "PCI.PAN", "count": 1}]})})
    clean(r.choices[0].message.content)


def chat_stream(chunk):
    def f():
        text, n = "", 0
        for ch in c.chat.completions.create(model="gpt-4o", stream=True, messages=[{"role": "user", "content": "x"}],
                                            metadata={"tw_mock": spec("py-cs-" + chunk, chunk)}):
            n += 1
            if ch.choices:
                text += ch.choices[0].delta.content or ""
        assert n >= 3, n
        clean(text)
    return f


def chat_helper():
    # the SDK's own accumulator (ChatCompletionStreamState) must cope with rewritten / empty-delta events
    with c.chat.completions.stream(model="gpt-4o", messages=[{"role": "user", "content": "x"}],
                                   metadata={"tw_mock": spec("py-ch-help", "adversarial")}) as s:
        for _ in s:
            pass
        final = s.get_final_completion()
    clean(final.choices[0].message.content)


def resp_stream(chunk):
    def f():
        text = ""
        for ev in c.responses.create(model="gpt-4o", input="x", stream=True, metadata={"tw_mock": spec("py-rs-" + chunk, chunk)}):
            if ev.type == "response.output_text.delta":
                text += ev.delta
        clean(text)
    return f


def resp_helper():
    with c.responses.stream(model="gpt-4o", input="x", metadata={"tw_mock": spec("py-rs-help", "adversarial")}) as s:
        for _ in s:
            pass
        final = s.get_final_response()
    clean(final.output_text)  # response.completed carries the full text: it must be redacted too


case("chat non-stream redacted", chat_nonstream)
for ch in ("token", "per-char", "adversarial"):
    case(f"chat stream redacted ({ch})", chat_stream(ch))
case("chat stream helper (ChatCompletionStreamState)", chat_helper)
for ch in ("token", "per-char", "adversarial"):
    case(f"responses stream redacted ({ch})", resp_stream(ch))
case("responses stream helper (get_final_response)", resp_helper)


def hosted_mcp():
    try:
        c.responses.create(model="gpt-4o", input="x", tools=[{"type": "mcp", "server_label": "s", "server_url": "https://example.invalid/mcp", "require_approval": "never"}])
    except openai.PermissionDeniedError:
        return
    raise AssertionError("hosted MCP tool was forwarded")


case("responses hosted MCP tool refused (403)", hosted_mcp)

if os.environ.get("TW_BLOCK") == "1":
    sec = json.dumps({"stream_id": "py-blk", "events": 30, "gap": "none", "chunk": "adversarial",
                      "inject": [{"class": "SECRET.AWS_ACCESS_KEY", "count": 1}]})

    def chat_block():
        text, finish = "", None
        try:
            for ch in c.chat.completions.create(model="gpt-4o", stream=True, messages=[{"role": "user", "content": "x"}], metadata={"tw_mock": sec}):
                if ch.choices:
                    text += ch.choices[0].delta.content or ""
                    finish = ch.choices[0].finish_reason or finish
        except openai.APIError:
            finish = "raised"
        assert "AKIA" not in text, text
        assert finish in ("content_filter", "raised"), finish

    def resp_block():
        text, failed_ev = "", False
        try:
            for ev in c.responses.create(model="gpt-4o", input="x", stream=True, metadata={"tw_mock": sec}):
                if ev.type == "response.output_text.delta":
                    text += ev.delta
                if ev.type == "response.failed":
                    failed_ev = True
        except openai.APIError:
            failed_ev = True
        assert "AKIA" not in text, text
        assert failed_ev

    case("chat mid-stream block (content_filter / APIError, no leak)", chat_block)
    case("responses mid-stream block (response.failed, no leak)", resp_block)

sys.exit(1 if failed else 0)
