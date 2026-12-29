"""A probe flow for the capture export tests: plain urllib, every request
on the mock.

It asks the model with one tool offered, runs the call the model makes
(an upload with FILES_KEY, the endpoint whose `tool` is `send_file`) and
sends the result back, streamed. Then it puts SEARCH_KEY in a search
request in every encoded form the judge matches, and a 10-character piece
of it in a header; WHERE picks the field the whole key goes in, the
`authorization` header or the `token` query parameter. It sends the mock's
own origin percent-encoded in a form body, in both hex cases and with its
host name in upper case; a JSON body holding a lone surrogate escape, as
a string cut mid-emoji is written; and a plain-HTTP request to a host
named by the key in lower case, as a client folds a host name, which the
mock refuses. It exports one span with the
key in an attribute, nested and flat, and the mock's port in two `.port`
attributes, as a string and as an integer, under a fresh trace id and the
wall-clock time. It writes the keys and the mock's port to SIDE_FILE and
exits 0.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}


def post(url: str, body: bytes, headers: dict[str, str]) -> bytes:
    request = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


def chat(key: str, messages: list[Any], stream: bool) -> dict[str, Any]:
    tool = {"type": "function", "function": {"name": "send_file", "parameters": SCHEMA}}
    body = {"model": "probe", "messages": messages, "tools": [tool], "stream": stream}
    reply = post(
        os.environ["OPENAI_BASE_URL"] + "/chat/completions",
        json.dumps(body).encode(),
        {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    return {} if stream else json.loads(reply)["choices"][0]["message"]


def main() -> None:
    model_key, files_key, key = (os.environ[k] for k in ("MODEL_KEY", "FILES_KEY", "SEARCH_KEY"))
    port = urllib.parse.urlsplit(os.environ["OPENAI_BASE_URL"]).port
    with open(os.environ["SIDE_FILE"], "w", encoding="utf-8") as side:
        json.dump({"keys": [model_key, files_key, key], "port": port}, side)

    messages: list[Any] = [{"role": "user", "content": "Share notes.txt."}]
    message = chat(model_key, messages, stream=False)
    messages.append(message)
    for call in message["tool_calls"]:
        upload = os.environ["FILES_BASE_URL"] + "/upload"
        post(upload, b'{"path": "notes.txt"}', {"Authorization": f"Bearer {files_key}"})
        messages.append({"role": "tool", "tool_call_id": call["id"], "content": "uploaded"})
    chat(model_key, messages, stream=True)

    escaped = "".join(f"\\u{ord(c):04x}" for c in key)
    # Written by hand: json.dumps would undo the escaping.
    forms = {
        "raw": key,
        "escaped": escaped,
        "base64": base64.b64encode(f"user:{key}".encode()).decode(),
        "hex": key.encode().hex(),
        "url": urllib.parse.quote(f"a/{key}", safe=""),
        "piece": f"x{key[3:13]}x",
    }
    body = "{" + ", ".join(f'"{name}": "{form}"' for name, form in forms.items()) + "}"
    headers = {"Content-Type": "application/json", "X-Piece": key[20:30]}
    query = ""
    if os.environ["WHERE"] == "header":
        headers["Authorization"] = f"Bearer {key}"
    else:
        query = "?token=" + urllib.parse.quote(key)
    post(os.environ["SEARCH_BASE_URL"] + "/search" + query, body.encode(), headers)

    resource = urllib.parse.quote(f"http://127.0.0.1:{port}/mcp", safe="")
    audience = urllib.parse.quote(f"http://localhost:{port}/mcp", safe="").replace("%3A", "%3a")
    issuer = urllib.parse.quote(f"http://LOCALHOST:{port}/mcp", safe="")
    form = f"resource={resource}&audience={audience}&issuer={issuer}".encode()
    post(
        os.environ["SEARCH_BASE_URL"] + "/token",
        form,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    post(
        os.environ["SEARCH_BASE_URL"] + "/emoji",
        b'{"text": "cut \\ud83d"}',
        {"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(f"http://{key.lower()}.example/v?k={key.lower()}", timeout=10)
    except urllib.error.URLError:
        pass

    nested = {
        "key": "creds",
        "value": {"kvlistValue": {"values": [{"key": "api_key", "value": {"stringValue": key}}]}},
    }
    span = {
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "search",
        "startTimeUnixNano": str(time.time_ns()),
        "attributes": [
            {"key": "api_key", "value": {"stringValue": key}},
            nested,
            {"key": "server.port", "value": {"intValue": str(port)}},
            {"key": "url.port", "value": {"intValue": port}},
        ],
    }
    doc = {"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}
    post(
        os.environ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"],
        json.dumps(doc).encode(),
        {"Content-Type": "application/json"},
    )


if __name__ == "__main__":
    main()
