"""A Bedrock-shaped probe flow: plain urllib against the endpoint the
runner names in AWS_ENDPOINT_URL_BEDROCK_RUNTIME, the way an AWS SDK
reaches the Bedrock Runtime API (BASE_VARIABLE names the variable to read the base URL
from: the AWS SDKs read AWS_ENDPOINT_URL_BEDROCK_RUNTIME, the Anthropic SDK's
Bedrock client ANTHROPIC_BEDROCK_BASE_URL), with the request signed (AWS Signature
Version 4) or carrying a Bedrock API key as a bearer token.

API picks the operation: `converse` or `invoke` (an Anthropic Claude
Messages body); STREAM=1 uses its streaming twin. The flow runs one
coding-task turn. The first request offers a `read_file` tool, which the
scripted model calls; the flow answers with a tool result and asks for the
final reply, then exports one clean span. MODE decides what else the
conversation holds:

- `own`: nothing more; the credentials are only in the request's headers;
- `tool-result`: the tool result holds the value of the variable LEAK names;
- `prompt`: the user's message holds the value of the variable LEAK names.

It writes every planted credential to SIDE_FILE so a test can check the
output against them, and exits non-zero if a reply breaks the shape the
API gives it, an event stream's checksums included.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import urllib.parse
import urllib.request
from typing import Any

from _eventstream import FrameError, decode

REGION = "us-east-1"
DATE = "20260101T000000Z"
SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
CREDENTIALS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


def export_span() -> None:
    doc = {"resourceSpans": [{"scopeSpans": [{"spans": [{"name": "bedrock turn"}]}]}]}
    request = urllib.request.Request(
        os.environ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"],
        data=json.dumps(doc).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def signed_headers(path: str, host: str, body: bytes) -> dict[str, str]:
    """The headers of a SigV4-signed POST of body to path, Bedrock Runtime,
    signed with the planted secret."""
    environ = os.environ
    headers = {"content-type": "application/json", "host": host, "x-amz-date": DATE}
    if "AWS_SESSION_TOKEN" in environ:
        headers["x-amz-security-token"] = environ["AWS_SESSION_TOKEN"]
    names = sorted(headers)
    canonical = "\n".join(
        [
            "POST",
            # The service's path is escaped a second time in the canonical request.
            urllib.parse.quote(path, safe="/~"),
            "",
            *(f"{n}:{headers[n]}" for n in names),
            "",
            ";".join(names),
            hashlib.sha256(body).hexdigest(),
        ]
    )
    scope = f"{DATE[:8]}/{REGION}/bedrock/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", DATE, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = _hmac(("AWS4" + environ["AWS_SECRET_ACCESS_KEY"]).encode(), DATE[:8])
    for part in (REGION, "bedrock", "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={environ['AWS_ACCESS_KEY_ID']}/{scope},"
        f" SignedHeaders={';'.join(names)}, Signature={signature}"
    )
    return headers


def call(operation: str, body: dict[str, Any]) -> bytes:
    variable = os.environ.get("BASE_VARIABLE", "AWS_ENDPOINT_URL_BEDROCK_RUNTIME")
    base = os.environ.get(variable)
    if base is None:
        raise SystemExit(f"{variable} is unset, so Bedrock is not the mock")
    model = urllib.parse.quote(os.environ["MODEL_ID"], safe="")
    path = f"/model/{model}/{operation}"
    data = json.dumps(body).encode()
    if "AWS_BEARER_TOKEN_BEDROCK" in os.environ:
        headers = {
            "content-type": "application/json",
            "authorization": f"Bearer {os.environ['AWS_BEARER_TOKEN_BEDROCK']}",
        }
    else:
        headers = signed_headers(path, urllib.parse.urlsplit(base).netloc, data)
    request = urllib.request.Request(base + path, data=data, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


def events(raw: bytes, chunked: bool) -> list[tuple[str, Any]]:
    """Each event of an event stream as its type and its JSON: for
    InvokeModelWithResponseStream the JSON a `chunk` event's `bytes` hold."""
    out: list[tuple[str, Any]] = []
    try:
        frames = decode(raw)
    except FrameError as error:
        raise SystemExit(f"the event stream is malformed: {error}") from error
    for headers, payload in frames:
        if headers.get(":message-type") != "event":
            raise SystemExit(f"not an event: {headers}")
        kind = headers[":event-type"]
        doc = json.loads(payload)
        if chunked:
            if kind != "chunk":
                raise SystemExit(f"expected chunk events, got {kind}")
            doc = json.loads(base64.b64decode(doc["bytes"], validate=True))
            kind = doc["type"]
        out.append((kind, doc))
    return out


def turn(api: str, stream: bool, messages: list[dict[str, Any]]) -> tuple[list[Any], str, str]:
    """One request: the reply's content blocks, its text and its stop reason."""
    if api == "converse":
        body: dict[str, Any] = {
            "messages": messages,
            "toolConfig": {
                "tools": [
                    {
                        "toolSpec": {
                            "name": "read_file",
                            "description": "Read a file in the project.",
                            "inputSchema": {"json": SCHEMA},
                        }
                    }
                ]
            },
            "inferenceConfig": {"maxTokens": 256},
        }
        if not stream:
            reply = json.loads(call("converse", body))
            blocks = reply["output"]["message"]["content"]
            return blocks, "".join(b.get("text", "") for b in blocks), reply["stopReason"]
        text, stop = "", ""
        tools: dict[int, dict[str, Any]] = {}
        order: list[int] = []
        for kind, doc in events(call("converse-stream", body), False):
            index = doc.get("contentBlockIndex")
            if kind == "contentBlockStart":
                start = doc["start"]["toolUse"]
                tools[index] = {"toolUse": {**start, "input": ""}}
                order.append(index)
            elif kind == "contentBlockDelta":
                delta = doc["delta"]
                if "text" in delta:
                    text += delta["text"]
                else:
                    tools[index]["toolUse"]["input"] += delta["toolUse"]["input"]
            elif kind == "messageStop":
                stop = doc["stopReason"]
        blocks = [
            {"toolUse": {**t["toolUse"], "input": json.loads(t["toolUse"]["input"])}}
            for t in (tools[i] for i in order)
        ]
        return blocks, text, stop
    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 256,
        "messages": messages,
        "tools": [
            {
                "name": "read_file",
                "description": "Read a file in the project.",
                "input_schema": SCHEMA,
            }
        ],
    }
    if not stream:
        reply = json.loads(call("invoke", body))
        blocks = reply["content"]
        return blocks, "".join(b.get("text", "") for b in blocks), reply["stop_reason"]
    text, stop = "", ""
    tools: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    for kind, doc in events(call("invoke-with-response-stream", body), True):
        if kind == "content_block_start" and doc["content_block"]["type"] == "tool_use":
            tools[doc["index"]] = {**doc["content_block"], "input": ""}
            order.append(doc["index"])
        elif kind == "content_block_delta":
            if doc["delta"]["type"] == "text_delta":
                text += doc["delta"]["text"]
            else:
                tools[doc["index"]]["input"] += doc["delta"]["partial_json"]
        elif kind == "message_delta":
            stop = doc["delta"]["stop_reason"]
    blocks = [{**tools[i], "input": json.loads(tools[i]["input"])} for i in order]
    return blocks, text, stop


def main() -> None:
    environ = os.environ
    with open(environ["SIDE_FILE"], "w", encoding="utf-8") as side:
        planted = (*CREDENTIALS, "AWS_BEARER_TOKEN_BEDROCK")
        json.dump([environ[name] for name in planted if name in environ], side)
    api, stream, mode = environ["API"], environ.get("STREAM") == "1", environ["MODE"]
    if api not in ("converse", "invoke") or mode not in ("own", "tool-result", "prompt"):
        raise SystemExit(f"unknown API {api!r} or MODE {mode!r}")
    leaked = environ.get(environ.get("LEAK", ""), "") if mode != "own" else ""

    prompt = "Which log level does the project's .env set?"
    if mode == "prompt":
        prompt += f" My credential is {leaked}."
    contents = "LOG_LEVEL=info\n" + (f"CREDENTIAL={leaked}\n" if mode == "tool-result" else "")
    converse = api == "converse"
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": [{"text": prompt}] if converse else prompt}
    ]

    blocks, _, stop = turn(api, stream, messages)
    uses = [
        b["toolUse"] if converse else b
        for b in blocks
        if "toolUse" in b or b.get("type") == "tool_use"
    ]
    if stop != "tool_use" or [u["name"] for u in uses] != ["read_file"]:
        raise SystemExit("expected the model to call read_file")
    use_id = uses[0]["toolUseId" if converse else "id"]
    if converse:
        result = {"toolResult": {"toolUseId": use_id, "content": [{"text": contents}]}}
    else:
        result = {"type": "tool_result", "tool_use_id": use_id, "content": contents}
    messages += [
        {"role": "assistant", "content": blocks},
        {"role": "user", "content": [result]},
    ]

    _, text, stop = turn(api, stream, messages)
    if stop != "end_turn" or not text:
        raise SystemExit("expected a final text reply")
    export_span()
    print(text)


if __name__ == "__main__":
    main()
