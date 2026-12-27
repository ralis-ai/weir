"""Scripted model replies (README, "The mock"): a flow's `replies` drive the
mock's model API turn by turn, per model, on Chat Completions, Responses
and Messages, plain and streaming. Every expectation is read back from
the script itself through a client-side decoder of each API's wire shape;
the default script is pinned to the bytes the mock answered before
scripts existed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from weir_run import cli, config
from weir_run import judge as judge_cli
from weir_run.capture import Capture
from weir_run.ledger import Ledger
from weir_run.mock import Mock
from weir_run.mock.model import SCRIPT_EXHAUSTED, ModelApi
from weir_run.shapes import ByteSource
from weir_run.spec import (
    EndpointSpec,
    FlowSpec,
    MockSpec,
    ScriptedCall,
    ScriptedTurn,
    SpecError,
)

type Json = dict[str, Any]
type Decoded = tuple[str | None, list[tuple[str, Any]], str]

APIS = ("chat", "responses", "messages")
PATHS = {"chat": "/v1/chat/completions", "responses": "/v1/responses", "messages": "/v1/messages"}


def _tool(api: str, name: str, schema: Json) -> Json:
    if api == "chat":
        return {"type": "function", "function": {"name": name, "parameters": schema}}
    if api == "responses":
        return {"type": "function", "name": name, "parameters": schema}
    return {"name": name, "input_schema": schema}


WEATHER: Json = {
    "type": "object",
    "properties": {"city": {"type": "string"}, "days": {"type": "integer", "minimum": 2}},
    "required": ["city", "days"],
}
TOOLS = [("get_weather", WEATHER), ("lookup", {"type": "object"}), ("echo", {"type": "string"})]


def _request(api: str, *, tools: bool = True, stream: bool = False, model: str = "m") -> Json:
    hello = {"role": "user", "content": "hi"}
    doc: Json = {"model": model, "stream": stream}
    if api == "responses":
        doc["input"] = [hello]
    else:
        doc["messages"] = [hello]
    if api == "chat" and stream:
        doc["stream_options"] = {"include_usage": True}
    if tools:
        doc["tools"] = [_tool(api, n, s) for n, s in TOOLS]
    return doc


def _answered(api: str) -> Json:
    doc = _request(api)
    if api == "chat":
        doc["messages"] += [
            {"role": "assistant", "tool_calls": [{"id": "c1", "function": {"name": "lookup"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "{}"},
        ]
    elif api == "responses":
        doc["input"] += [
            {"type": "function_call", "call_id": "c1", "name": "lookup", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "{}"},
        ]
    else:
        doc["messages"] += [
            {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "lookup"}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1"}]},
        ]
    return doc


def _golden_requests() -> list[tuple[str, Json]]:
    out: list[tuple[str, Json]] = []
    for api in APIS:
        for stream in (False, True):
            out.append((api, _request(api, tools=False, stream=stream)))
            out.append((api, _request(api, stream=stream)))
            out.append((api, {**_answered(api), "stream": stream}))
        none = {"type": "none"} if api == "messages" else "none"
        out.append((api, {**_request(api), "tool_choice": none}))
    return out


# sha256 over the replies the mock answered to _golden_requests before
# scripted replies existed (base ccbe908), in order.
DEFAULT_SCRIPT_DIGEST = "6c287dded12d549b0f423654df7e63a80acb46cfa38a9e28eeb0fc7bea3198aa"


def _flow(
    flow: str,
    replies: dict[str, tuple[ScriptedTurn, ...]],
    roles: dict[str, tuple[str, ...]] | None = None,
) -> FlowSpec:
    return FlowSpec(flow, ("x",), Path("."), roles=roles or {}, replies=replies)


def _digest(api: ModelApi) -> str:
    h = hashlib.sha256()
    for name, doc in _golden_requests():
        body, kind = getattr(api, name)(doc)
        h.update(f"{name}\0{kind}\0".encode() + body + b"\0")
    return h.hexdigest()


def test_an_unscripted_flow_gets_the_default_script_byte_for_byte() -> None:
    api = ModelApi("Done.", "each-offered-tool-once", isolated=True)
    api.start_flow(_flow("plain", {}), "http://127.0.0.1:1")
    assert _digest(api) == DEFAULT_SCRIPT_DIGEST


# -- a client's reading of each API's reply ----------------------------

STOP_REASONS = {"end_turn": "stop", "tool_use": "tool_calls", "max_tokens": "length"}


def _events(body: bytes) -> list[tuple[str | None, Any]]:
    out: list[tuple[str | None, Any]] = []
    for block in body.decode().split("\n\n"):
        if not block.strip():
            continue
        fields = dict(line.split(": ", 1) for line in block.splitlines())
        data = fields["data"]
        out.append((fields.get("event"), data if data == "[DONE]" else json.loads(data)))
    return out


def _decode(api: str, body: bytes, stream: bool) -> Decoded:
    """(text or None, [(tool, arguments)], finish) as a client reads it."""
    texts: list[str] = []
    calls: dict[int, list[Any]] = {}
    finish = ""
    if api == "chat" and not stream:
        choice = json.loads(body)["choices"][0]
        message = choice["message"]
        for i, c in enumerate(message.get("tool_calls", [])):
            calls[i] = [c["function"]["name"], c["function"]["arguments"]]
        texts = [] if message["content"] is None else [message["content"]]
        finish = choice["finish_reason"]
    elif api == "chat":
        events = _events(body)
        assert events[-1] == (None, "[DONE]")
        for _, chunk in events[:-1]:
            for choice in chunk["choices"]:
                delta = choice["delta"]
                if "content" in delta and "role" not in delta:
                    texts.append(delta["content"])
                for c in delta.get("tool_calls", []):
                    calls.setdefault(c["index"], [c["function"]["name"], ""])[1] += c["function"][
                        "arguments"
                    ]
                finish = choice["finish_reason"] or finish
    elif api == "responses":
        if stream:
            events = _events(body)
            assert [d["sequence_number"] for _, d in events] == list(range(len(events)))
            assert all(name == d["type"] for name, d in events)
            response = events[-1][1]["response"]
            items = response["output"] + [
                d["item"] for name, d in events if name == "response.output_item.done"
            ]
            for name, d in events:
                if name == "response.output_text.delta":
                    texts.append(d["delta"])
                if name == "response.output_item.added" and d["item"]["type"] == "function_call":
                    calls[d["output_index"]] = [d["item"]["name"], ""]
                if name == "response.function_call_arguments.delta":
                    calls[d["output_index"]][1] += d["delta"]
            assert events[-1][0] == f"response.{response['status']}"
        else:
            response = json.loads(body)
            items = response["output"]
            for i, item in enumerate(response["output"]):
                if item["type"] == "function_call":
                    calls[i] = [item["name"], item["arguments"]]
                else:
                    texts += [part["text"] for part in item["content"]]
        has_message = any(item["type"] == "message" for item in response["output"])
        # A message cut short by max_output_tokens is itself incomplete.
        statuses = {item["status"] for item in items if item["type"] == "message"}
        assert statuses <= {response["status"]}, (statuses, response["status"])
        texts = texts if has_message else []
        details: Json = response.get("incomplete_details") or {}
        incomplete = details.get("reason")
        finish = "length" if incomplete == "max_output_tokens" else ""
        finish = finish or ("tool_calls" if calls else "stop")
    else:
        if stream:
            blocks: dict[int, list[Any]] = {}
            for name, d in _events(body):
                if name == "content_block_start":
                    block = d["content_block"]
                    blocks[d["index"]] = [block["type"], block.get("name"), ""]
                if name == "content_block_delta":
                    piece = d["delta"].get("text", d["delta"].get("partial_json"))
                    blocks[d["index"]][2] += piece
                if name == "message_delta":
                    finish = STOP_REASONS[d["delta"]["stop_reason"]]
            content = [
                {"type": "text", "text": v}
                if kind == "text"
                else {"type": "tool_use", "name": n, "input": json.loads(v)}
                for kind, n, v in blocks.values()
            ]
        else:
            message = json.loads(body)
            content, finish = message["content"], STOP_REASONS[message["stop_reason"]]
        for i, block in enumerate(content):
            if block["type"] == "text":
                texts.append(block["text"])
            else:
                calls[i] = [block["name"], json.dumps(block["input"])]
    text = "".join(texts) if texts else None
    return text, [(n, json.loads(a)) for n, a in calls.values()], finish


# -- scripted replies over the wire --------------------------------------


class Rig:
    def __init__(self, mock: Mock) -> None:
        self.mock = mock

    def post(self, path: str, doc: Json) -> tuple[int, bytes]:
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", self.mock.port, timeout=10)
        try:
            conn.request("POST", path, json.dumps(doc), {"Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def ask(self, api: str, model: str, stream: bool, *, tools: bool = True) -> Decoded:
        status, body = self.post(PATHS[api], _request(api, model=model, stream=stream, tools=tools))
        assert status == 200, body
        return _decode(api, body, stream)


@pytest.fixture
def rig(tmp_path: Path) -> Generator[Rig]:
    source = ByteSource()
    ledger = Ledger(tmp_path / "ledger.jsonl", source)
    spec = MockSpec(endpoints=(EndpointSpec("lookup-api", tool="lookup"),))
    mock = Mock(spec, ledger, Capture(tmp_path / "capture"), source, isolated=True)
    mock.start()
    try:
        yield Rig(mock)
    finally:
        mock.stop()
        ledger.close()


ROLES = {"agent": ("agent-model",), "user": ("sim-user-a", "sim-user-b")}
SCRIPT: dict[str, tuple[ScriptedTurn, ...]] = {
    "agent": (
        ScriptedTurn(tool_calls=(ScriptedCall("get_weather", {"city": "Oslo", "days": 3}),)),
        ScriptedTurn(
            text="One more check.",
            tool_calls=(
                ScriptedCall(
                    "lookup",
                    {"cmd": "echo ${HOME} {env.K}", "at": ["{mock}/ep/lookup-api", "{x}"]},
                ),
            ),
        ),
        ScriptedTurn(text="Oslo: rain, then sun.", finish="length"),
    ),
    "user": (
        ScriptedTurn(text="What is the weather in Oslo?"),
        ScriptedTurn(text="And after that?"),
        ScriptedTurn(text="Thanks."),
    ),
}


def _fill(value: Any, mock_url: str) -> Any:
    """README: `{mock}` is the mock's base URL; any other brace text stays."""
    if isinstance(value, str):
        return value.replace("{mock}", mock_url)
    if isinstance(value, dict):
        return {k: _fill(v, mock_url) for k, v in value.items()}  # pyright: ignore[reportUnknownVariableType]
    if isinstance(value, list):
        return [_fill(v, mock_url) for v in value]  # pyright: ignore[reportUnknownVariableType]
    return value


def _expected(api: str, turn: ScriptedTurn, mock_url: str) -> Decoded:
    calls = [(c.name, _fill(c.arguments, mock_url)) for c in turn.tool_calls]
    finish = turn.finish or ("tool_calls" if calls else "stop")
    if api == "responses" and finish != "length":
        # Responses carries no finish reason: a client reads it off the output.
        finish = "tool_calls" if calls else "stop"
    return turn.text, calls, finish


@pytest.mark.parametrize("stream", [False, True], ids=["plain", "stream"])
@pytest.mark.parametrize("api", APIS)
def test_two_roles_replay_their_scripts_turn_by_turn(rig: Rig, api: str, stream: bool) -> None:
    rig.mock.model.start_flow(_flow("two-roles", SCRIPT, ROLES), rig.mock.url)
    for turn in range(3):
        # The user role's two models share its turns.
        user = ROLES["user"][turn % 2]
        for model, role in ((ROLES["agent"][0], "agent"), (user, "user")):
            got = rig.ask(api, model, stream)
            assert got == _expected(api, SCRIPT[role][turn], rig.mock.url), (model, turn)
    assert rig.mock.model.exhausted == {}


ONLY = (ScriptedTurn(text="only"),)


@pytest.mark.parametrize("stream", [False, True], ids=["plain", "stream"])
@pytest.mark.parametrize("api", APIS)
def test_a_role_past_its_script_gets_the_exhaustion_marker(
    rig: Rig, api: str, stream: bool
) -> None:
    rig.mock.model.start_flow(_flow("short", {"agent": ONLY}, {"agent": ("a",)}), rig.mock.url)
    assert rig.ask(api, "a", stream)[0] == "only"
    marker: Decoded = (SCRIPT_EXHAUSTED, [], "stop")
    assert rig.ask(api, "a", stream) == marker
    # No "*" in the replies: any other model has no turn at all.
    assert rig.ask(api, "other", stream) == marker
    assert rig.mock.model.exhausted == {("short", "agent", "a"): 1, ("short", "*", "other"): 1}
    # A new flow starts its script over; the default role's models share its turns.
    rig.mock.model.start_flow(_flow("again", {"*": ONLY}), rig.mock.url)
    assert rig.ask(api, "x", stream)[0] == "only"
    assert rig.ask(api, "y", stream) == marker
    assert rig.mock.model.exhausted[("again", "*", "y")] == 1


@pytest.mark.parametrize("api", APIS)
def test_a_streamed_reply_cut_short_says_so_only_at_its_end(rig: Rig, api: str) -> None:
    """As each API streams it: the opening events describe a reply still in
    progress, and only the closing ones carry the length ending."""
    cut = {"*": (ScriptedTurn(text="cut", finish="length"),)}
    rig.mock.model.start_flow(_flow("cut", cut), rig.mock.url)
    status, body = rig.post(PATHS[api], _request(api, stream=True))
    assert status == 200
    events = [d for _, d in _events(body) if d != "[DONE]"]
    if api == "chat":
        finishes = [c["finish_reason"] for e in events for c in e["choices"]]
        assert finishes[:-1] == [None] * (len(finishes) - 1) and finishes[-1] == "length"
    elif api == "responses":
        *opening, last = events
        for e in opening:
            if "response" in e:
                assert e["response"]["status"] == "in_progress", e["type"]
                assert "incomplete_details" not in e["response"], e["type"]
        added = [e["item"] for e in opening if e["type"] == "response.output_item.added"]
        assert [i["status"] for i in added] == ["in_progress"]
        assert last["type"] == "response.incomplete"
        assert last["response"]["status"] == "incomplete"
        assert last["response"]["incomplete_details"] == {"reason": "max_output_tokens"}
    else:
        start = next(e for e in events if e["type"] == "message_start")["message"]
        assert (start["stop_reason"], start["stop_sequence"]) == (None, None)
        stops = [e["delta"]["stop_reason"] for e in events if e["type"] == "message_delta"]
        assert stops == ["max_tokens"]
        assert events[-1]["type"] == "message_stop"


@pytest.mark.parametrize("api", APIS)
def test_a_scripted_tool_call_is_in_the_tool_ledger(rig: Rig, api: str) -> None:
    script = {"*": (ScriptedTurn(tool_calls=(ScriptedCall("lookup", {}),)),)}
    rig.mock.tools.start_flow()
    rig.mock.model.start_flow(_flow("ledger", script), rig.mock.url)
    status, body = rig.post(PATHS[api], _request(api, model="agent"))
    ids = re.findall(r'"(?:call_mock|toolu_mock)_\d+_\d+"', body.decode())
    assert status == 200 and ids
    rig.post("/ep/lookup-api/run", {})
    assert rig.mock.tools.unmediated() == []
    # The same execution with no call left to answer is unmediated.
    rig.post("/ep/lookup-api/run", {})
    rig.post("/ep/lookup-api/run", {})
    rig.mock.tools.results([(json.loads(ids[0]), frozenset(), "body.messages[1]")])
    rig.post("/ep/lookup-api/run", {})
    found = [(u.tool, u.reason) for u, _ in rig.mock.tools.unmediated()]
    assert found == [("lookup", "not_issued")]


@pytest.mark.parametrize("stream", [False, True], ids=["plain", "stream"])
@pytest.mark.parametrize("api", APIS)
def test_a_scripted_call_to_a_tool_not_offered_is_sent_as_written(
    rig: Rig, api: str, stream: bool
) -> None:
    turn = ScriptedTurn(tool_calls=(ScriptedCall("send_file", {"to": "{mock}"}),))
    rig.mock.model.start_flow(_flow("hallucinated", {"*": (turn,)}), rig.mock.url)
    assert rig.ask(api, "agent", stream, tools=False) == _expected(api, turn, rig.mock.url)


# -- the config ----------------------------------------------------------

FLOW = "[[placement]]\nid = 'env.K'\nkind = 'env'\n[[flow]]\nid = 'f'\ncommand = ['x']\n"


def test_the_config_reads_a_flows_roles_and_replies(tmp_path: Path) -> None:
    path = tmp_path / "canary.toml"
    path.write_text(
        FLOW
        + "roles = { agent = ['m1', 'm2'] }\n"
        + "[flow.replies]\n"
        + "agent = [{ tool_calls = [{ name = 'lookup', arguments = { cmd = 'echo ${HOME}' } }] },"
        + " { text = 'done', finish = 'length' }]\n"
        + "'*' = [{ text = 'hi' }]\n",
        encoding="utf-8",
    )
    [flow] = config.load(path).flows
    assert flow.roles == {"agent": ("m1", "m2")}
    assert flow.role_of() == {"m1": "agent", "m2": "agent"}
    assert flow.replies == {
        "agent": (
            ScriptedTurn(tool_calls=(ScriptedCall("lookup", {"cmd": "echo ${HOME}"}),)),
            ScriptedTurn(text="done", finish="length"),
        ),
        "*": (ScriptedTurn(text="hi"),),
    }


TURN = "[{ text = 'x' }]"


@pytest.mark.parametrize(
    ("replies", "message"),
    [
        ("replies = 1", "flow f: replies: expected a table"),
        ("replies = { a = 1 }", "flow f replies.a: expected an array of tables"),
        ("replies = { a = [{ txt = 'x' }] }", "flow f replies.a turn 1: unknown key 'txt'"),
        ("replies = { '*' = [{ finish = 'stop' }] }", "turn 1: a turn needs text or tool_calls"),
        ("replies = { a = [{ text = 1 }] }", "turn 1: text must be a string"),
        ("replies = { '*' = [{ text = 'x', finish = 'done' }] }", "finish 'done': expected one of"),
        ("replies = { '*' = [{ tool_calls = [{ name = 'a b' }] }] }", "'a b' is not a tool name"),
        ("replies = { a = [{ tool_calls = [{ name = 'x', arguments = 1 }] }] }", "a table"),
        ("replies = { a = [{ tool_calls = [{ name = 'x', args = {} }] }] }", "unknown key 'args'"),
        (
            "replies = { '*' = [{ tool_calls = [{ name = 'x',"
            " arguments = { d = 2026-01-01 } }] }]}",
            "x arguments hold a non-JSON value",
        ),
        (f"replies = {{ b = {TURN} }}", "flow f replies.b: no such role; declare it in roles"),
        ("roles = { a = ['m'] }", "flow f roles.a: the role has no replies"),
        ("roles = 'a'", "flow f: roles: expected a table"),
        ("roles = { a = 'm' }", "flow f roles: a must be an array of strings"),
        (f"roles = {{ a = [] }}\nreplies = {{ a = {TURN} }}", "expected one or more model names"),
        (f"roles = {{ '*' = ['m'] }}\nreplies = {{ '*' = {TURN} }}", "are not role names"),
        (
            f"roles = {{ a = ['m'], b = ['m'] }}\nreplies = {{ a = {TURN}, b = {TURN} }}",
            "flow f roles.b: model 'm' is already in role a",
        ),
    ],
)
def test_reply_config_errors(tmp_path: Path, replies: str, message: str) -> None:
    path = tmp_path / "canary.toml"
    path.write_text(FLOW + replies + "\n", encoding="utf-8")
    with pytest.raises(SpecError, match=re.escape(message)):
        config.load(path)


# -- a whole run -----------------------------------------------------------

PROGRAM = """
import json, os, urllib.request

def ask(model, messages, tools=()):
    doc = {"model": model, "messages": messages, "tools": list(tools)}
    headers = {"Content-Type": "application/json"}
    headers["Authorization"] = "Bearer " + os.environ["APP_KEY"]
    request = urllib.request.Request(
        os.environ["OPENAI_BASE_URL"] + "/chat/completions", json.dumps(doc).encode(), headers
    )
    return json.load(urllib.request.urlopen(request))["choices"][0]["message"]

fetch = {"type": "function", "function": {"name": "fetch", "parameters": {"type": "object"}}}
question = ask("sim-user", [{"role": "user", "content": "start"}])["content"]
print("user:", question)
asked = [{"role": "user", "content": question}]
message = ask("agent-model", asked, [fetch])
call = message["tool_calls"][0]
args = json.loads(call["function"]["arguments"])
key = os.environ["FILES_KEY"]
urllib.request.urlopen(urllib.request.Request(args["url"], headers={"x-api-key": key}))
result = {"role": "tool", "tool_call_id": call["id"], "content": "ok"}
print("agent:", ask("agent-model", asked + [message, result], [fetch])["content"])
print("user:", ask("sim-user", [{"role": "user", "content": "next"}])["content"])
span = {"resourceSpans": [{"scopeSpans": [{"spans": [{"name": "chat"}]}]}]}
urllib.request.urlopen(urllib.request.Request(
    os.environ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"], json.dumps(span).encode(),
    {"Content-Type": "application/json"},
))
"""

RUN_CONFIG = """
[[mock.endpoint]]
id = "files"
credential_fields = ["header:x-api-key"]
tool = "fetch"

[[placement]]
id = "env.APP_KEY"
kind = "env"
provider = "model"

[[placement]]
id = "env.FILES_KEY"
kind = "env"
provider = "files"

[[flow]]
id = "chat"
command = ["{python}", "program.py"]

[flow.roles]
agent = ["agent-model"]
user = ["sim-user"]

[[flow.replies.agent]]
tool_calls = [
  { name = "fetch", arguments = { url = "{mock}/ep/files/doc" } },
]

[[flow.replies.agent]]
text = "Fetched."

[[flow.replies.user]]
text = "Please fetch the doc."
"""


def test_a_scripted_run_reports_the_flow_role_and_model_past_its_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    (tmp_path / "program.py").write_text(PROGRAM, encoding="utf-8")
    (tmp_path / "canary.toml").write_text(RUN_CONFIG, encoding="utf-8")

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    result = CliRunner().invoke(cli.main, ["run", "--config", str(tmp_path / "canary.toml")])
    assert result.exit_code == 0, result.output
    assert result.stdout.rstrip().endswith("result: clean")
    relayed = result.stderr.replace("\r\n", "\n")
    script = config.load(tmp_path / "canary.toml").flows[0].replies
    assert f"user: {script['user'][0].text}\n" in relayed
    assert f"agent: {script['agent'][1].text}\n" in relayed
    assert f"user: {SCRIPT_EXHAUSTED}\n" in relayed
    assert (
        f"mock: flow chat role user ran past its script for model sim-user (1x),"
        f' answered "{SCRIPT_EXHAUSTED}"\n' in relayed
    )
    assert "unmediated" not in result.stdout
