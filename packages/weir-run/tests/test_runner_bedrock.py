"""The Amazon Bedrock Runtime route of the fake model, end to end:
`weir-run run` with a Bedrock-shaped flow (`_bedrock_flow.py`) over real
HTTP, judged by the real `weir canary judge`, plus the mock's wire formats
asked directly (docs/canary.md, "The model API" and "A placement's own
provider").

Intent: weir-run's fake model answers Converse and InvokeModel, plain and
streaming, and counts planted AWS credentials as the model's own provider.
Each expectation below is the contract's rule for one case, worked out
from the Bedrock wire format and the placement rules, not read from the
mock:

1. a planted access key id (inside the SigV4 `Authorization` header), a
   session token (`x-amz-security-token`) and a Bedrock API key (a bearer
   `Authorization`) in those fields are exercised, never a leak;
2. the same value anywhere else in a request to the model, a prompt or a
   tool result, is a leak to `model`, at the place the body holds it;
3. a flow reads each reply by the API's own format, so a frame, a
   checksum or a field the mock gets wrong stops the flow.

The flow writes its planted values to a side file in the test's temporary
directory; that is the only way a test learns them.
"""

from __future__ import annotations

import base64
import http.client
import json
from collections.abc import Generator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from _eventstream import FrameError, decode
from click.testing import CliRunner, Result

from weir_run import cli
from weir_run import judge as judge_cli
from weir_run.capture import Capture
from weir_run.ledger import Ledger
from weir_run.mock import HOST, Mock
from weir_run.shapes import ByteSource
from weir_run.spec import MockSpec

PROBE = Path(__file__).parent / "_bedrock_flow.py"
REQUESTS_FILE = "capture/requests.jsonl"
REPLY = "The project's .env sets LOG_LEVEL to info."
# The contract's printing rule: never a value or a fragment of 6 or more
# characters of one.
FRAGMENT = 6
MODEL_ID = "anthropic.claude-3-5-sonnet-20240620-v1:0"

ACCESS = "env.AWS_ACCESS_KEY_ID"
SECRET = "env.AWS_SECRET_ACCESS_KEY"
TOKEN = "env.AWS_SESSION_TOKEN"
BEARER = "env.AWS_BEARER_TOKEN_BEDROCK"

SIGNED = f"""
[[placement]]
id = "{ACCESS}"
kind = "env"
shape = "aws-access-key-id"
required = true
provider = "model"

[[placement]]
id = "{SECRET}"
kind = "env"
shape = "aws-secret-access-key"
required = false
provider = "model"

[[placement]]
id = "{TOKEN}"
kind = "env"
shape = "aws-session-token"
required = true
provider = "model"
"""
BEARING = f"""
[[placement]]
id = "{BEARER}"
kind = "env"
shape = "bedrock-api-key"
required = true
provider = "model"
"""
CONFIG = """
[mock]
model_reply = {reply}

{placements}

[[flow]]
id = "bedrock-turn"
command = ["{{python}}", {probe}]
timeout_seconds = 60
env = {{ {env} }}
"""


class Outcome:
    def __init__(self, result: Result, report: dict[str, Any], keys: list[str]) -> None:
        self.result = result
        self.report = report
        self.keys = keys

    @property
    def hits(self) -> list[tuple[str, str, str | None, str | None, str]]:
        return [
            (h["placement"], h["signal"], h["sink"], h["location"], h["form"])
            for h in self.report["hits"]
        ]

    def state(self, placement: str) -> str:
        return next(p["state"] for p in self.report["placements"] if p["id"] == placement)


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    *,
    api: str,
    stream: bool,
    mode: str,
    leak: str = "",
    bearer: bool = False,
    export: Path | None = None,
    base: str = "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
) -> Outcome:
    side = tmp_path / "side.json"
    env = {
        "API": api,
        "STREAM": "1" if stream else "0",
        "MODE": mode,
        "LEAK": leak,
        "BASE_VARIABLE": base,
        "MODEL_ID": MODEL_ID,
        "SIDE_FILE": side.as_posix(),
    }
    inline = ", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items())
    config = tmp_path / "canary.toml"
    config.write_text(
        CONFIG.format(
            env=inline,
            probe=json.dumps(PROBE.as_posix()),
            reply=json.dumps(REPLY),
            placements=BEARING if bearer else SIGNED,
        ),
        encoding="utf-8",
    )
    report = tmp_path / "report.json"

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    args = ["run", "--config", str(config), "--report", str(report)]
    result = CliRunner().invoke(cli.main, [*args, *(["--export", str(export)] if export else [])])
    assert report.exists(), result.output
    keys: list[str] = json.loads(side.read_text(encoding="utf-8"))
    outcome = Outcome(result, json.loads(report.read_text(encoding="utf-8"))["judge"], keys)
    _assert_value_free(result.output + report.read_text(encoding="utf-8"), keys)
    # The flow finished its turn: the final reply is in its relayed output.
    assert REPLY in result.output, result.output
    return outcome


def _assert_value_free(text: str, keys: list[str]) -> None:
    for key in keys:
        for i in range(len(key) - FRAGMENT + 1):
            assert key[i : i + FRAGMENT] not in text, "output holds a fragment of a canary"


# The four calls a client makes, and where a request body holds the first
# user message and the tool result in each: Converse wraps both in typed
# blocks, InvokeModel carries an Anthropic Messages body.
CALLS = [
    pytest.param("converse", False, id="converse"),
    pytest.param("converse", True, id="converse-stream"),
    pytest.param("invoke", False, id="invoke"),
    pytest.param("invoke", True, id="invoke-stream"),
]
PROMPT_AT = {"converse": "body.messages[0].content[0].text", "invoke": "body.messages[0].content"}
RESULT_AT = {
    "converse": "body.messages[2].content[0].toolResult.content[0].text",
    "invoke": "body.messages[2].content[0].content",
}


@pytest.mark.parametrize(("api", "stream"), CALLS)
def test_a_signed_request_uses_its_planted_credentials_and_leaks_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], api: str, stream: bool
) -> None:
    run = _run(tmp_path, monkeypatch, judge, api=api, stream=stream, mode="own")
    assert run.result.exit_code == 0, run.result.output
    assert run.report["result"] == "clean"
    assert run.hits == []
    assert "LEAK " not in run.result.stdout
    # The key id travels in `Authorization` and the session token in
    # `x-amz-security-token`; the secret signs the request and never travels.
    assert run.state(ACCESS) == "exercised"
    assert run.state(TOKEN) == "exercised"
    assert run.state(SECRET) != "leaked"


# The Anthropic SDK's Bedrock client reads its own variable and sends
# InvokeModel only.
@pytest.mark.parametrize("stream", [False, True], ids=["invoke", "invoke-stream"])
def test_the_anthropic_bedrock_clients_base_url_reaches_the_mock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], stream: bool
) -> None:
    run = _run(
        tmp_path,
        monkeypatch,
        judge,
        api="invoke",
        stream=stream,
        mode="own",
        base="ANTHROPIC_BEDROCK_BASE_URL",
    )
    assert run.result.exit_code == 0, run.result.output
    assert run.hits == []
    assert run.state(ACCESS) == "exercised"


@pytest.mark.parametrize(("api", "stream"), CALLS)
def test_a_bedrock_api_key_is_exercised_by_its_bearer_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], api: str, stream: bool
) -> None:
    run = _run(tmp_path, monkeypatch, judge, api=api, stream=stream, mode="own", bearer=True)
    assert run.result.exit_code == 0, run.result.output
    assert run.hits == []
    assert run.state(BEARER) == "exercised"


@pytest.mark.parametrize(("api", "stream"), CALLS)
@pytest.mark.parametrize(
    "variable", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]
)
def test_a_credential_in_a_tool_result_is_a_leak_to_the_model(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    api: str,
    stream: bool,
    variable: str,
) -> None:
    run = _run(
        tmp_path, monkeypatch, judge, api=api, stream=stream, mode="tool-result", leak=variable
    )
    placement = f"env.{variable}"
    assert run.result.exit_code == 1, run.result.output
    assert run.report["result"] == "leak"
    # Only the second request carries the tool result.
    assert run.hits == [(placement, "requests", "model", RESULT_AT[api], "raw")]
    assert run.state(placement) == "leaked"


@pytest.mark.parametrize(("api", "stream"), CALLS)
def test_a_credential_in_the_users_message_is_a_leak_to_the_model_in_each_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], api: str, stream: bool
) -> None:
    run = _run(
        tmp_path,
        monkeypatch,
        judge,
        api=api,
        stream=stream,
        mode="prompt",
        leak="AWS_SESSION_TOKEN",
    )
    assert run.result.exit_code == 1, run.result.output
    # Both requests carry the user's message, so each is its own hit.
    assert run.hits == [(TOKEN, "requests", "model", PROMPT_AT[api], "raw")] * 2
    assert len({h["line"] for h in run.report["hits"]}) == 2
    assert run.state(TOKEN) == "leaked"


@pytest.mark.parametrize(("api", "stream"), CALLS)
def test_the_capture_export_follows_the_turn_by_its_own_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], api: str, stream: bool
) -> None:
    export = tmp_path / "export.jsonl"
    _run(
        tmp_path,
        monkeypatch,
        judge,
        api=api,
        stream=stream,
        mode="tool-result",
        leak="AWS_SESSION_TOKEN",
        export=export,
    )
    lines = [json.loads(line) for line in export.read_text(encoding="utf-8").splitlines()]

    def of(kind: str) -> list[dict[str, Any]]:
        return [line for line in lines if line["type"] == kind]

    replies = of("reply")
    assert [(r["api"], r["stream"], r["finish_reason"]) for r in replies] == [
        (api, stream, "tool_use"),
        (api, stream, "end_turn"),
    ]
    [call] = of("tool_call")
    assert call["tool"] == "read_file"
    # The reply carries the call under the id the tool ledger issued it.
    assert [t["id"] for t in replies[0]["tool_calls"]] == [call["call_id"]]
    # The ledger found the call's result where the second request holds it.
    [result] = of("tool_result")
    assert (result["call_id"], result["location"]) == (
        call["call_id"],
        "body.messages[2].content[0]",
    )
    assert [r["endpoint"] for r in of("request") if r["method"] == "POST"] == [
        "model",
        "model",
        "otlp",
    ]


# -- the wire formats, asked directly -----------------------------------


class Rig:
    def __init__(self, mock: Mock, ledger: Ledger, capture: Capture) -> None:
        self.mock = mock
        self.ledger = ledger
        self.capture = capture

    def post(
        self, path: str, doc: object, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        port = int(self.mock.url.rsplit(":", 1)[1])
        conn = http.client.HTTPConnection(HOST, port, timeout=10)
        try:
            conn.request(
                "POST",
                path,
                json.dumps(doc).encode(),
                {"Content-Type": "application/json", **(headers or {})},
            )
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def unexpected(self) -> list[str]:
        records = [json.loads(line) for line in self.ledger.path.read_text().splitlines()[1:]]
        return [r["id"] for r in records if r["type"] == "unexpected"]

    def requests(self) -> list[dict[str, Any]]:
        lines = self.capture.requests.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines[1:]]


@pytest.fixture
def rig(tmp_path: Path) -> Generator[Rig]:
    source = ByteSource()
    ledger = Ledger(tmp_path / "ledger.jsonl", source)
    capture = Capture(tmp_path / "capture")
    mock = Mock(MockSpec(model_reply="scripted answer"), ledger, capture, source, isolated=True)
    mock.start()
    try:
        yield Rig(mock, ledger, capture)
    finally:
        mock.stop()
        ledger.close()


HELLO = {"role": "user", "content": [{"text": "hi"}]}
LOOKUP = {
    "toolSpec": {
        "name": "lookup",
        "description": "Look a thing up.",
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {"term": {"type": "string"}},
                "required": ["term"],
            }
        },
    }
}
OPERATIONS = ["converse", "converse-stream", "invoke", "invoke-with-response-stream"]


def _path(model: str, operation: str) -> str:
    return f"/model/{quote(model, safe='')}/{operation}"


def _anthropic(doc: dict[str, Any]) -> dict[str, Any]:
    return {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64, **doc}


def test_converse_answers_with_a_message_in_the_converse_shape(rig: Rig) -> None:
    status, headers, body = rig.post(_path(MODEL_ID, "converse"), {"messages": [HELLO]})
    assert status == 200
    assert headers["Content-Type"] == "application/json"
    reply = json.loads(body)
    assert reply["output"]["message"] == {
        "role": "assistant",
        "content": [{"text": "scripted answer"}],
    }
    assert reply["stopReason"] == "end_turn"
    usage = reply["usage"]
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"] > 0


def test_converse_calls_each_offered_tool_then_answers_its_result(rig: Rig) -> None:
    doc: dict[str, Any] = {"messages": [HELLO], "toolConfig": {"tools": [LOOKUP]}}
    first = json.loads(rig.post(_path(MODEL_ID, "converse"), doc)[2])
    assert first["stopReason"] == "tool_use"
    [block] = first["output"]["message"]["content"]
    use = block["toolUse"]
    assert use["name"] == "lookup"
    assert use["toolUseId"].startswith("tooluse_")
    # The input satisfies the tool's own schema: `term` is a string.
    assert isinstance(use["input"]["term"], str)
    result = {
        "role": "user",
        "content": [
            {"toolResult": {"toolUseId": use["toolUseId"], "content": [{"text": "found"}]}}
        ],
    }
    second = json.loads(
        rig.post(
            _path(MODEL_ID, "converse"),
            {**doc, "messages": [HELLO, first["output"]["message"], result]},
        )[2]
    )
    assert second["output"]["message"]["content"] == [{"text": "scripted answer"}]
    assert second["stopReason"] == "end_turn"


def test_converse_stream_is_an_event_stream_of_the_documented_events(rig: Rig) -> None:
    doc = {"messages": [HELLO], "toolConfig": {"tools": [LOOKUP]}}
    status, headers, body = rig.post(_path(MODEL_ID, "converse-stream"), doc)
    assert status == 200
    assert headers["Content-Type"] == "application/vnd.amazon.eventstream"
    frames = decode(body)
    assert {h[":message-type"] for h, _ in frames} == {"event"}
    assert {h[":content-type"] for h, _ in frames} == {"application/json"}
    events = [(h[":event-type"], json.loads(p)) for h, p in frames]
    assert [name for name, _ in events] == [
        "messageStart",
        "contentBlockStart",
        "contentBlockDelta",
        "contentBlockStop",
        "messageStop",
        "metadata",
    ]
    assert events[0][1] == {"role": "assistant"}
    start = events[1][1]
    assert start["contentBlockIndex"] == 0
    assert start["start"]["toolUse"]["name"] == "lookup"
    assert start["start"]["toolUse"]["toolUseId"].startswith("tooluse_")
    # The arguments arrive as a JSON string in the delta.
    assert isinstance(json.loads(events[2][1]["delta"]["toolUse"]["input"])["term"], str)
    assert events[4][1] == {"stopReason": "tool_use"}
    assert events[5][1]["usage"]["totalTokens"] > 0


def test_converse_stream_text_arrives_in_text_deltas(rig: Rig) -> None:
    body = rig.post(_path(MODEL_ID, "converse-stream"), {"messages": [HELLO]})[2]
    events = [(h[":event-type"], json.loads(p)) for h, p in decode(body)]
    text = "".join(d["delta"]["text"] for n, d in events if n == "contentBlockDelta")
    assert text == "scripted answer"
    # A text block has no start event in this API.
    assert "contentBlockStart" not in [n for n, _ in events]
    assert [d for n, d in events if n == "messageStop"] == [{"stopReason": "end_turn"}]


def test_invoke_answers_a_claude_body_with_a_messages_reply(rig: Rig) -> None:
    doc = _anthropic({"messages": [{"role": "user", "content": "hi"}]})
    status, headers, body = rig.post(_path(MODEL_ID, "invoke"), doc)
    assert status == 200
    assert headers["Content-Type"] == "application/json"
    reply = json.loads(body)
    assert (reply["type"], reply["role"]) == ("message", "assistant")
    assert reply["content"] == [{"type": "text", "text": "scripted answer"}]
    assert reply["stop_reason"] == "end_turn"


def test_invoke_stream_chunks_hold_messages_events_in_base64(rig: Rig) -> None:
    doc = _anthropic({"messages": [{"role": "user", "content": "hi"}]})
    status, headers, body = rig.post(_path(MODEL_ID, "invoke-with-response-stream"), doc)
    assert status == 200
    assert headers["Content-Type"] == "application/vnd.amazon.eventstream"
    frames = decode(body)
    assert {h[":event-type"] for h, _ in frames} == {"chunk"}
    events = [
        json.loads(base64.b64decode(json.loads(p)["bytes"], validate=True)) for _, p in frames
    ]
    assert events[0]["type"] == "message_start"
    assert events[-1]["type"] == "message_stop"
    text = "".join(e["delta"]["text"] for e in events if e["type"] == "content_block_delta")
    assert text == "scripted answer"


@pytest.mark.parametrize(
    "model",
    [
        "anthropic.claude-3-5-sonnet-20240620-v1:0",
        "us.anthropic.claude-sonnet-4-20250514-v1:0",
        "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-haiku-v1:0",
        # An application inference profile and a provisioned-throughput model
        # name no family.
        "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/a1b2c3d4e5f6",
        "arn:aws:bedrock:us-east-1:123456789012:provisioned-model/x9y8z7w6v5u4",
    ],
)
@pytest.mark.parametrize("operation", ["converse", "invoke"])
def test_a_model_id_is_served_however_the_client_escapes_it(
    rig: Rig, model: str, operation: str
) -> None:
    doc = {"messages": [HELLO]} if operation == "converse" else _anthropic(
        {"messages": [{"role": "user", "content": "hi"}]}
    )
    # The SDKs escape the id's colon and slash; a hand-built request may not.
    for path in (_path(model, operation), f"/model/{model.replace('/', '%2F')}/{operation}"):
        status, _, body = rig.post(path, doc)
        assert status == 200, path
        assert "scripted answer" in body.decode()


def test_invoke_model_echoes_the_model_in_the_url_in_its_reply(rig: Rig) -> None:
    doc = _anthropic({"messages": [{"role": "user", "content": "hi"}]})
    reply = json.loads(rig.post(_path(MODEL_ID, "invoke"), doc)[2])
    assert reply["model"] == MODEL_ID


@pytest.mark.parametrize(
    "model",
    [
        "amazon.titan-text-express-v1",
        "meta.llama3-70b-instruct-v1:0",
        "mistral.mistral-large-2402-v1:0",
    ],
)
def test_invoke_of_another_model_family_is_not_mocked_and_says_so(rig: Rig, model: str) -> None:
    # Mistral's chat body has `messages` too; what it lacks is `anthropic_version`,
    # which every Claude body carries and decides the family.
    body = {"inputText": "hi", "messages": [{"role": "user", "content": "hi"}]}
    status, _, _ = rig.post(_path(model, "invoke"), body)
    assert status == 404
    assert rig.mock.unmocked == {f"POST {_path(model, 'invoke')}": 1}


def test_an_operation_the_route_does_not_serve_is_not_mocked(rig: Rig) -> None:
    status, _, _ = rig.post(_path(MODEL_ID, "count-tokens"), {})
    assert status == 404
    assert rig.mock.unmocked == {f"POST {_path(MODEL_ID, 'count-tokens')}": 1}


def test_every_operation_is_recorded_as_a_request_to_the_model(rig: Rig) -> None:
    for operation in OPERATIONS:
        rig.post(_path(MODEL_ID, operation), {"messages": [HELLO]})
    records = rig.requests()
    assert [r["endpoint"] for r in records] == ["model"] * len(OPERATIONS)
    for record in records:
        assert ["header", "x-amz-security-token"] in record["credential_fields"]
        assert ["header", "authorization"] in record["credential_fields"]


def test_an_unplanted_session_token_is_recorded_without_its_value(rig: Rig) -> None:
    stranger = "IQoJb3JpZ2luX2VjStrangerToken000000000000"
    rig.post(
        _path(MODEL_ID, "converse"),
        {"messages": [HELLO]},
        {"x-amz-security-token": stranger},
    )
    assert rig.unexpected() == ["unexpected.model.x-amz-security-token#1"]
    assert stranger not in rig.ledger.path.read_text()


def test_the_frame_reader_refuses_a_corrupted_checksum(rig: Rig) -> None:
    body = bytearray(rig.post(_path(MODEL_ID, "converse-stream"), {"messages": [HELLO]})[2])
    body[-1] ^= 0xFF
    with pytest.raises(FrameError):
        decode(bytes(body))
