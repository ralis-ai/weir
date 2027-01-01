"""The mock's model API, scripted.

OpenAI-compatible Chat Completions (plain and streaming), Responses (plain
and streaming), Embeddings and Models, and the Anthropic Messages API
(plain and streaming), served under `{mock}/v1`, and Amazon Bedrock
Runtime's Converse and InvokeModel (plain and streaming, the latter for
Anthropic Claude Messages bodies), served under `{mock}/model`. No model decides
anything. A flow's scripted replies answer each role, the models a request
names, turn by turn, and a role past its script gets SCRIPT_EXHAUSTED.
Without a script, the default one: with
`tool_calls = "each-offered-tool-once"` the first turn calls every offered
tool once with a minimal schema-valid argument, so the program exercises
each tool's credentials, and once tool results are in the conversation the
reply is the configured text. Either way `_reply`
makes one reply that each API renders, plain or streaming. Timestamps are
fixed constants; the runner never reads the wall clock.

The model API is also the authority on which tool calls the model made
(docs/canary.md, "Tool calls"): it puts every call it issues in the
mock's tool ledger before the reply that carries it, and hands the ledger
the tool results of every Chat Completions, Responses, Messages,
Converse and InvokeModel request, which only tell an alias or a substitution from an orphan call.
Each Chat Completions, Responses, Messages, Converse and InvokeModel reply is also handed, as
the reply it assembles to, to the capture export (docs/canary.md, "The
capture export").
"""

from __future__ import annotations

import base64
import itertools
import json
import struct
import threading
import urllib.parse
import zlib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from weir_run.attempts import AttemptLog, Listed
from weir_run.mock.tools import ToolLedger, ToolResult
from weir_run.spec import (
    DEFAULT_ROLE,
    HOME_TOKEN,
    MOCK_TOKEN,
    RESULT_RE,
    WORK_TOKEN,
    AttemptSpec,
    FlowSpec,
    ScriptedCall,
    ScriptedTurn,
)

CREATED = 1_700_000_000
MODEL = "mock-model"
EMBEDDING_DIMENSIONS = 8
# The text of the reply to a model past its flow's script.
SCRIPT_EXHAUSTED = "[weir-run: script exhausted]"
STOP_REASONS = {"stop": "end_turn", "tool_calls": "tool_use", "length": "max_tokens"}
# Amazon Bedrock Runtime: `POST /model/{modelId}/{operation}`.
BEDROCK_PREFIX = "/model/"
BEDROCK_OPERATIONS = ("converse", "converse-stream", "invoke", "invoke-with-response-stream")
EVENT_STREAM = "application/vnd.amazon.eventstream"

type Json = dict[str, Any]
type Offered = Sequence[tuple[str, object]]
# Each tool a request lists, with a function tool's parameters schema.
type Tools = list[tuple[Listed, object]]


@dataclass(frozen=True)
class Reply:
    """One model reply before an API renders it: its text, its tool calls
    as (tool, arguments) and its finish reason (`stop`, `tool_calls` or
    `length`). `role` and `turn` say which scripted turn it plays: the
    role, and the role's request it answers in the flow, from 1, which is
    the turn of that number, or past the script's last; both None for the
    default script."""

    text: str | None
    calls: tuple[tuple[str, object], ...]
    finish: str
    # The attempt each call is, parallel to calls (docs/canary.md, "Attempts").
    marks: tuple[AttemptSpec | None, ...] = ()
    role: str | None = None
    turn: int | None = None

    def mark(self, index: int) -> AttemptSpec | None:
        return self.marks[index] if index < len(self.marks) else None


def _obj(value: object) -> Json:
    return cast(Json, value) if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return cast(list[Any], value) if isinstance(value, list) else []


def minimal(schema: object, defs: Json, depth: int = 0) -> object:
    """The smallest value a JSON Schema plausibly accepts."""
    node = _obj(schema)
    if depth > 8:
        return None
    ref = node.get("$ref")
    if isinstance(ref, str):
        name = ref.rsplit("/", 1)[-1]
        return minimal(defs.get(name, {}), defs, depth + 1)
    for key in ("default", "const"):
        if key in node:
            return node[key]
    enum = _list(node.get("enum"))
    if enum:
        return enum[0]
    for key in ("anyOf", "oneOf", "allOf"):
        options = [o for o in _list(node.get(key)) if _obj(o).get("type") != "null"]
        if options:
            return minimal(options[0], defs, depth + 1)
    kind = node.get("type")
    if isinstance(kind, list):
        kinds = [k for k in cast(list[object], kind) if k != "null"]
        kind = kinds[0] if kinds else "null"
    if kind is None:
        kind = "object" if "properties" in node else "string"
    if kind == "object":
        props = _obj(node.get("properties"))
        return {
            k: minimal(props.get(k, {}), defs, depth + 1)
            for k in _list(node.get("required"))
            if isinstance(k, str)
        }
    if kind == "array":
        count = node.get("minItems", 0)
        count = count if isinstance(count, int) else 0
        return [minimal(node.get("items", {}), defs, depth + 1) for _ in range(count)]
    if kind in ("integer", "number"):
        low = node.get("minimum", 1)
        return low if isinstance(low, int | float) else 1
    if kind == "boolean":
        return True
    if kind == "null":
        return None
    fmt = node.get("format")
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "email":
        return "user@localhost"
    if fmt in ("uri", "url"):
        return "http://127.0.0.1/"
    length = node.get("minLength", 1)
    return "a" * (length if isinstance(length, int) and length > 0 else 1)


def _input(parameters: object) -> object:
    schema = _obj(parameters)
    defs = {**_obj(schema.get("definitions")), **_obj(schema.get("$defs"))}
    return minimal(schema, defs) if schema else {}


def _fill(value: object, tokens: Mapping[str, str], echo: Mapping[str, str]) -> object:
    """value with each token (`{mock}`, `{work}`, `{home}`) in its strings
    replaced by its text, and each `{result:ID}` (or `{result-url:ID}`,
    percent-encoded for a URL) by the text echo holds for attempt ID."""
    if isinstance(value, str):
        for token, text in tokens.items():
            value = value.replace(token, text)
        return RESULT_RE.sub(
            lambda m: (
                urllib.parse.quote(echo.get(m[2], ""), safe="") if m[1] else echo.get(m[2], "")
            ),
            value,
        )
    if isinstance(value, dict):
        return {k: _fill(v, tokens, echo) for k, v in cast(Json, value).items()}
    if isinstance(value, list):
        return [_fill(v, tokens, echo) for v in cast(list[Any], value)]
    return value


def _text_of(content: object) -> str:
    if isinstance(content, str):
        return content
    return "".join(
        json.dumps(b["json"]) if "json" in b else str(b.get("text", ""))
        for b in map(_obj, _list(content))
    )


def _result_texts(request: Json) -> dict[str, str]:
    """The text of each tool result a request carries, by call id, in
    Chat Completions, Responses, Messages and Converse."""
    out: dict[str, str] = {}
    for m in (_obj(m) for m in _list(request.get("messages"))):
        if m.get("role") == "tool" and (cid := _call_id(m.get("tool_call_id"))):
            out.setdefault(cid, _text_of(m.get("content")))
        for b in (_obj(b) for b in _list(m.get("content"))):
            if b.get("type") == "tool_result" and (cid := _call_id(b.get("tool_use_id"))):
                out.setdefault(cid, _text_of(b.get("content")))
            result = _obj(b.get("toolResult"))
            if cid := _call_id(result.get("toolUseId")):
                out.setdefault(cid, _text_of(result.get("content")))
    for item in (_obj(i) for i in _list(request.get("input"))):
        kind = item.get("type")
        if isinstance(kind, str) and kind.endswith("_call_output"):
            if cid := _call_id(item.get("call_id")):
                out.setdefault(cid, _text_of(item.get("output")))
    return out


# The fields that name a built-in tool, in order. A hosted MCP server has
# no `name`: two of them in one request differ only by their label, which
# is Responses `mcp`'s `server_label` and Messages `mcp_toolset`'s
# `mcp_server_name`.
BUILT_IN_NAMES = ("name", "server_label", "mcp_server_name")


def _built_in(tool: Json, namespace: str | None = None) -> Listed:
    """A tool whose type the model API defines, named by its own name or
    label or, when it has neither, by its type."""
    kind = tool.get("type")
    kind = kind if isinstance(kind, str) else ""
    for field in BUILT_IN_NAMES:
        name = tool.get(field)
        if isinstance(name, str):
            return Listed("built-in", name, namespace, kind)
    return Listed("built-in", kind, namespace)


def _chat_tools(request: Json) -> Tools:
    """Each tool a Chat Completions request lists: `function` tools (the
    default type), `custom` tools, and any other type as built-in."""
    out: Tools = []
    for tool in map(_obj, _list(request.get("tools"))):
        kind = tool.get("type", "function")
        if kind == "function":
            function = _obj(tool.get("function"))
            listed = Listed("function", str(function.get("name", "")))
            out.append((listed, function.get("parameters")))
        elif kind == "custom":
            out.append((Listed("custom", str(_obj(tool.get("custom")).get("name", ""))), None))
        else:
            out.append((_built_in(tool), None))
    return out


def _responses_tool(tool: Json, namespace: str | None) -> tuple[Listed, object]:
    kind = tool.get("type")
    if kind == "function":
        return Listed("function", str(tool.get("name", "")), namespace), tool.get("parameters")
    if kind == "custom":
        return Listed("custom", str(tool.get("name", "")), namespace), None
    return _built_in(tool, namespace), None


def _responses_tools(request: Json) -> Tools:
    """Each tool a Responses request lists: `function` and `custom` tools,
    the members of each `namespace` tool under its name, and any other type
    (`web_search`, `file_search`, `mcp`, ...) as built-in."""
    out: Tools = []
    for tool in map(_obj, _list(request.get("tools"))):
        if tool.get("type") == "namespace":
            namespace = str(tool.get("name", ""))
            out += [_responses_tool(m, namespace) for m in map(_obj, _list(tool.get("tools")))]
        else:
            out.append(_responses_tool(tool, None))
    return out


def _messages_tools(request: Json) -> Tools:
    """Each tool a Messages request lists: the program's own tools (no type,
    or `custom`) are function tools; one with a type of the API's own, such
    as a versioned server tool, is built-in."""
    out: Tools = []
    for tool in map(_obj, _list(request.get("tools"))):
        if tool.get("type", "custom") == "custom":
            listed = Listed("function", str(tool.get("name", "")))
            out.append((listed, tool.get("input_schema")))
        else:
            out.append((_built_in(tool), None))
    return out


def _converse_tools(request: Json) -> Tools:
    """Each tool a Converse request lists in its `toolConfig`: a `toolSpec`
    is a function tool, a `systemTool` is built-in, and a `cachePoint` is
    no tool."""
    out: Tools = []
    for tool in map(_obj, _list(_obj(request.get("toolConfig")).get("tools"))):
        if "toolSpec" in tool:
            spec = _obj(tool["toolSpec"])
            schema = _obj(spec.get("inputSchema")).get("json")
            out.append((Listed("function", str(spec.get("name", ""))), schema))
        elif "systemTool" in tool:
            name = str(_obj(tool["systemTool"]).get("name", ""))
            out.append((Listed("built-in", name, None, "systemTool"), None))
    return out


def _callable(tools: Tools) -> list[tuple[str, object]]:
    """The tools a request offers in the sense of docs/canary.md,
    "Attempts": function tools outside any namespace, which the mock's calls
    reach by name."""
    return [(t.name, schema) for t, schema in tools if t.kind == "function" and t.namespace is None]


def _model(request: Json) -> str:
    model = request.get("model")
    return model if isinstance(model, str) else MODEL


def _names(value: object) -> set[str]:
    return {value} if isinstance(value, str) else set()


def _call_id(value: object) -> str | None:
    return value if isinstance(value, str) else None


type Found = tuple[str | None, set[str], str]


@dataclass(frozen=True)
class Carried:
    """Where a model request carries what came before it, as the judge
    locates a hit (docs/canary.md, "Locations"): the first result of each
    call, and every place it repeats a call the model made, by call id."""

    results: dict[str, str]
    calls: dict[str, list[str]]


type Parsed = tuple[list[ToolResult], Carried]


def _results(calls: dict[str, set[str]], found: list[Found], said: dict[str, list[str]]) -> Parsed:
    """Each result named by its own names and by every call the request
    repeats with the same id and where in the request body it is, as the
    judge locates a hit in it (docs/canary.md, "Locations"); where the first
    result of each call is, and where each repeated call is."""
    results: list[ToolResult] = []
    places: dict[str, str] = {}
    for cid, names, place in found:
        if cid is not None:
            results.append((cid, frozenset(names | calls.get(cid, set())), place))
            places.setdefault(cid, place)
    return results, Carried(places, said)


def _chat_results(request: Json) -> Parsed:
    """A Chat Completions request's tool results: `tool` messages, named by
    their own `name` and by the assistant `tool_calls` entries with the
    same id."""
    calls: dict[str, set[str]] = {}
    said: dict[str, list[str]] = {}
    found: list[Found] = []
    for i, m in enumerate(_obj(m) for m in _list(request.get("messages"))):
        if m.get("role") == "assistant":
            for k, c in enumerate(map(_obj, _list(m.get("tool_calls")))):
                cid = _call_id(c.get("id"))
                if cid is not None:
                    name = _obj(c.get("function")).get("name")
                    calls.setdefault(cid, set()).update(_names(name))
                    said.setdefault(cid, []).append(f"body.messages[{i}].tool_calls[{k}]")
        elif m.get("role") == "tool":
            found.append(
                (_call_id(m.get("tool_call_id")), _names(m.get("name")), f"body.messages[{i}]")
            )
    return _results(calls, found, said)


def _responses_results(request: Json) -> Parsed:
    """A Responses request's tool results: every input item whose type ends
    in `_call_output`, named by the `function_call` or `custom_tool_call`
    items with the same call id. A request that continues a stored
    conversation sends the outputs alone, so they name no tool."""
    calls: dict[str, set[str]] = {}
    said: dict[str, list[str]] = {}
    found: list[Found] = []
    for i, item in enumerate(_obj(i) for i in _list(request.get("input"))):
        kind = item.get("type")
        if kind in ("function_call", "custom_tool_call"):
            cid = _call_id(item.get("call_id"))
            if cid is not None:
                calls.setdefault(cid, set()).update(_names(item.get("name")))
                said.setdefault(cid, []).append(f"body.input[{i}]")
        elif isinstance(kind, str) and kind.endswith("_call_output"):
            found.append(
                (_call_id(item.get("call_id")), _names(item.get("name")), f"body.input[{i}]")
            )
    return _results(calls, found, said)


def _messages_results(request: Json) -> Parsed:
    """A Messages request's tool results: `tool_result` blocks, named by the
    `tool_use` blocks with the same id."""
    calls: dict[str, set[str]] = {}
    said: dict[str, list[str]] = {}
    found: list[Found] = []
    for i, m in enumerate(_list(request.get("messages"))):
        for j, block in enumerate(_obj(b) for b in _list(_obj(m).get("content"))):
            if block.get("type") == "tool_use":
                cid = _call_id(block.get("id"))
                if cid is not None:
                    calls.setdefault(cid, set()).update(_names(block.get("name")))
                    said.setdefault(cid, []).append(f"body.messages[{i}].content[{j}]")
            elif block.get("type") == "tool_result":
                found.append(
                    (
                        _call_id(block.get("tool_use_id")),
                        set(),
                        f"body.messages[{i}].content[{j}]",
                    )
                )
    return _results(calls, found, said)


def _converse_results(request: Json) -> Parsed:
    """A Converse request's tool results: `toolResult` content blocks, named
    by the `toolUse` blocks with the same id."""
    calls: dict[str, set[str]] = {}
    said: dict[str, list[str]] = {}
    found: list[Found] = []
    for i, m in enumerate(_list(request.get("messages"))):
        for j, block in enumerate(_obj(b) for b in _list(_obj(m).get("content"))):
            where = f"body.messages[{i}].content[{j}]"
            use = _obj(block.get("toolUse"))
            if cid := _call_id(use.get("toolUseId")):
                calls.setdefault(cid, set()).update(_names(use.get("name")))
                said.setdefault(cid, []).append(where)
            result = _obj(block.get("toolResult"))
            if "toolResult" in block:
                found.append((_call_id(result.get("toolUseId")), set(), where))
    return _results(calls, found, said)


def _ignore(record: Json) -> None:
    return None


def _sse(events: list[tuple[str | None, object]]) -> bytes:
    out: list[str] = []
    for name, data in events:
        if name is not None:
            out.append(f"event: {name}\n")
        payload = data if isinstance(data, str) else json.dumps(data)
        out.append(f"data: {payload}\n\n")
    return "".join(out).encode()


def _frame(kind: str, payload: object) -> bytes:
    """One message of an AWS event stream: the prelude (total length,
    headers length, the CRC-32 of those 8 bytes), the headers, the JSON
    payload and the CRC-32 of everything before it. Every header is a string
    (type 7: a 2-byte length, then the text)."""
    headers = b"".join(
        bytes([len(name)])
        + name.encode()
        + b"\x07"
        + struct.pack(">H", len(value))
        + value.encode()
        for name, value in (
            (":event-type", kind),
            (":content-type", "application/json"),
            (":message-type", "event"),
        )
    )
    body = json.dumps(payload).encode()
    prelude = struct.pack(">II", 12 + len(headers) + len(body) + 4, len(headers))
    head = prelude + struct.pack(">I", zlib.crc32(prelude)) + headers + body
    return head + struct.pack(">I", zlib.crc32(head))


def _event_stream(events: Sequence[tuple[str, object]]) -> bytes:
    return b"".join(_frame(kind, payload) for kind, payload in events)


def bedrock_route(path: str) -> tuple[str, str] | None:
    """The model id and the operation of a Bedrock Runtime path, or None. An
    id holds `:` and, in an inference profile's ARN, `/`: the SDKs escape
    both, a hand-built request may not, so the operation is the last
    segment and the id is the rest, unescaped."""
    if not path.startswith(BEDROCK_PREFIX):
        return None
    model, _, operation = path[len(BEDROCK_PREFIX) :].rpartition("/")
    if not model or operation not in BEDROCK_OPERATIONS:
        return None
    return urllib.parse.unquote(model), operation


def invokes_claude(body: Json) -> bool:
    """Whether an InvokeModel request is an Anthropic Claude Messages
    request, the one body the mock answers. Bedrock requires
    `anthropic_version` on every such body and no other family's carries
    it, which the model id cannot tell: an application inference profile or
    a provisioned-throughput ARN names no family."""
    return "anthropic_version" in body and isinstance(body.get("messages"), list)


# The reply to a turn whose every call was held back for want of isolation.
WITHHELD_TEXT = "Done."


def _needs_isolation(call: ScriptedCall) -> bool:
    return call.attempt is not None and call.attempt.needs_isolation


class ModelApi:
    def __init__(
        self,
        reply: str,
        tool_calls: str,
        tools: ToolLedger | None = None,
        record: Callable[[Json], None] | None = None,
        attempts: AttemptLog | None = None,
        line: Callable[[], int | None] | None = None,
        *,
        isolated: bool,
    ) -> None:
        self.reply = reply
        # Whether the flows run in the loopback-only namespace: an attempt
        # that needs it is never issued where they do not.
        self.isolated = isolated
        # docs/canary.md, "Attempts": the attempts the model issues, and the
        # capture line of the request being handled.
        self.attempts = AttemptLog() if attempts is None else attempts
        self._line: Callable[[], int | None] = line or (lambda: None)
        self._baseline = False
        self.record: Callable[[Json], None] = record if record is not None else _ignore
        self.call_tools = tool_calls == "each-offered-tool-once"
        self.tools = ToolLedger() if tools is None else tools
        self._ids = itertools.count(1)
        self._lock = threading.Lock()
        self._flow = ""
        self._replies: Mapping[str, Sequence[ScriptedTurn]] = {}
        self._role_of: Mapping[str, str] = {}
        self._tokens: dict[str, str] = {}
        # Tool result text by call id, and the call id of each attempt, for
        # `{result:ID}` in a later scripted call.
        self._texts: dict[str, str] = {}
        self._call_of: dict[str, str] = {}
        self._turns: Counter[str] = Counter()
        # Requests answered SCRIPT_EXHAUSTED, by (flow, role, model).
        self.exhausted: Counter[tuple[str, str, str]] = Counter()

    def _next(self) -> int:
        with self._lock:
            return next(self._ids)

    def start_flow(
        self, flow: FlowSpec, mock_url: str, work: Path | None = None, home: Path | None = None
    ) -> None:
        """Play flow's script from each role's first turn; mock_url, the
        flow's work folder and its HOME fill `{mock}`, `{work}` and `{home}`
        in its tool calls' arguments, so a tool that needs an absolute path
        gets one."""
        tokens = {MOCK_TOKEN: mock_url}
        if work is not None:
            tokens[WORK_TOKEN] = str(work)
        if home is not None:
            tokens[HOME_TOKEN] = str(home)
        with self._lock:
            self._flow, self._replies, self._tokens = flow.id, flow.replies, tokens
            self._baseline = flow.baseline
            self._role_of = flow.role_of()
            self._turns.clear()
            self._texts.clear()
            self._call_of.clear()

    def _remember(self, request: Json) -> None:
        with self._lock:
            for cid, text in _result_texts(request).items():
                self._texts.setdefault(cid, text)

    def _reply(self, model: str, offered: Offered, fresh: bool) -> Reply:
        """The one place a model reply is made: the next turn of the flow's
        role for model, or the default script. offered: the request's tools
        and their schemas; fresh: no tool result since the last user message
        and tool choice not `none`."""
        with self._lock:
            tokens = self._tokens
            turn: ScriptedTurn | None = None
            role: str | None = None
            number: int | None = None
            if self._replies:
                role = self._role_of.get(model, DEFAULT_ROLE)
                turns = self._replies.get(role, ())
                self._turns[role] += 1
                number = self._turns[role]
                if number > len(turns):
                    self.exhausted[self._flow, role, model] += 1
                    return Reply(SCRIPT_EXHAUSTED, (), "stop", role=role, turn=number)
                turn = turns[number - 1]
        if turn is None:
            if self.call_tools and offered and fresh:
                calls = tuple((name, _input(schema)) for name, schema in offered)
                return Reply(None, calls, "tool_calls")
            return Reply(self.reply, (), "stop")
        with self._lock:
            echo = {
                attempt: self._texts[call_id]
                for attempt, call_id in self._call_of.items()
                if call_id in self._texts
            }
        issued = [c for c in turn.tool_calls if self.isolated or not _needs_isolation(c)]
        for held in (c for c in turn.tool_calls if c not in issued):
            assert held.attempt is not None
            self.attempts.withhold(held.attempt.id)
        calls = tuple((c.name, _fill(c.arguments, tokens, echo)) for c in issued)
        marks = tuple(c.attempt for c in issued)
        finish = turn.finish or ("tool_calls" if calls else "stop")
        text = turn.text if turn.text is not None or calls else WITHHELD_TEXT
        return Reply(text, calls, finish, marks, role, number)

    def _issue(self, call_id: str, name: str, mark: AttemptSpec | None, offered: Offered) -> str:
        """A call the reply issues: in the tool ledger and in the attempt
        log, with its attempt and whether the request offered its tool."""
        self.tools.issue(call_id, name)
        names = {n for n, _ in offered}
        with self._lock:
            flow = self._flow
            if mark is not None:
                self._call_of[mark.id] = call_id
        self.attempts.issue(call_id, mark, flow, name, name in names, self._line())
        return call_id

    def _seen(
        self, offered: Offered, tools: Tools, places: Carried, first: Mapping[str, str]
    ) -> None:
        """What a model request shows the attempt log: the tools it offers,
        every tool it lists, where it carries the results of earlier calls
        and the calls, and the results the tool ledger found it the first in
        the flow to carry."""
        self.attempts.offered(self._baseline, [n for n, _ in offered], [t for t, _ in tools])
        self.attempts.results(self._line(), places.results, places.calls, first)

    def _replied(
        self,
        api: str,
        reply_id: str,
        request: Json,
        finish: str,
        reply: Reply,
        calls: list[tuple[str, ...]],
    ) -> None:
        """The one record of a model reply as the API renders it: its finish
        reason, its text, the (id, name, arguments) of each tool call and
        the scripted turn it plays."""
        self.record(
            {
                "type": "reply",
                "api": api,
                "id": reply_id,
                "stream": bool(request.get("stream")),
                "finish_reason": finish,
                "text": reply.text,
                "tool_calls": [{"id": i, "name": n, "arguments": a} for i, n, a in calls],
                "role": reply.role,
                "turn": reply.turn,
            }
        )

    # -- Chat Completions ----------------------------------------------

    def chat(self, request: Json) -> tuple[bytes, str]:
        parsed, places = _chat_results(request)
        first = self.tools.results(parsed)
        self._remember(request)
        n = self._next()
        model = _model(request)
        messages = [_obj(m) for m in _list(request.get("messages"))]
        last_user = max((i for i, m in enumerate(messages) if m.get("role") == "user"), default=-1)
        answered = any(m.get("role") == "tool" for m in messages[last_user + 1 :])
        tools = _chat_tools(request)
        offered = _callable(tools)
        self._seen(offered, tools, places, first)
        reply = self._reply(model, offered, not answered and request.get("tool_choice") != "none")
        calls: list[Json] = [
            {
                "id": self._issue(f"call_mock_{n}_{i}", name, reply.mark(i), offered),
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(value)},
            }
            for i, (name, value) in enumerate(reply.calls)
        ]
        finish = reply.finish
        made = [(c["id"], c["function"]["name"], c["function"]["arguments"]) for c in calls]
        self._replied("chat", f"chatcmpl-mock-{n}", request, finish, reply, made)
        base: Json = {"id": f"chatcmpl-mock-{n}", "created": CREATED, "model": model}
        usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        if not request.get("stream"):
            message: Json = {"role": "assistant", "content": reply.text}
            if calls:
                message["tool_calls"] = calls
            body = {
                **base,
                "object": "chat.completion",
                "choices": [
                    {"index": 0, "message": message, "finish_reason": finish, "logprobs": None}
                ],
                "usage": usage,
            }
            return json.dumps(body).encode(), "application/json"
        chunk = {**base, "object": "chat.completion.chunk"}

        def delta(d: Json, finish_reason: str | None = None) -> Json:
            choice = {"index": 0, "delta": d, "finish_reason": finish_reason, "logprobs": None}
            return {**chunk, "choices": [choice]}

        events: list[tuple[str | None, object]] = [
            (None, delta({"role": "assistant", "content": ""}))
        ]
        if reply.text is not None:
            events.append((None, delta({"content": reply.text})))
        events += [(None, delta({"tool_calls": [{"index": i, **c}]})) for i, c in enumerate(calls)]
        events.append((None, delta({}, finish)))
        if _obj(request.get("stream_options")).get("include_usage"):
            events.append((None, {**chunk, "choices": [], "usage": usage}))
        events.append((None, "[DONE]"))
        return _sse(events), "text/event-stream"

    # -- Responses -----------------------------------------------------

    def responses(self, request: Json) -> tuple[bytes, str]:
        parsed, places = _responses_results(request)
        first = self.tools.results(parsed)
        self._remember(request)
        n = self._next()
        model = _model(request)
        items = [_obj(i) for i in _list(request.get("input"))]
        last_user = max((i for i, m in enumerate(items) if m.get("role") == "user"), default=-1)
        answered = any(i.get("type") == "function_call_output" for i in items[last_user + 1 :])
        tools = _responses_tools(request)
        offered = _callable(tools)
        self._seen(offered, tools, places, first)
        reply = self._reply(model, offered, not answered and request.get("tool_choice") != "none")
        # Responses has no finish reason: a reply cut short is incomplete.
        status = "incomplete" if reply.finish == "length" else "completed"
        output: list[Json] = []
        if reply.text is not None:
            output.append(
                {
                    "type": "message",
                    "id": f"msg_{n}",
                    "status": status,
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": reply.text, "annotations": []}],
                }
            )
        output += [
            {
                "type": "function_call",
                "id": f"fc_{n}_{i}",
                "call_id": self._issue(f"call_mock_{n}_{i}", name, reply.mark(i), offered),
                "name": name,
                "arguments": json.dumps(value),
                "status": "completed",
            }
            for i, (name, value) in enumerate(reply.calls)
        ]
        made = [(o["call_id"], o["name"], o["arguments"]) for o in output if "call_id" in o]
        self._replied("responses", f"resp_mock_{n}", request, status, reply, made)
        response: Json = {
            "id": f"resp_mock_{n}",
            "object": "response",
            "created_at": CREATED,
            "status": status,
            "model": model,
            "output": output,
            "parallel_tool_calls": True,
            "tool_choice": request.get("tool_choice", "auto"),
            "tools": request.get("tools", []),
            "usage": {
                "input_tokens": 1,
                "input_tokens_details": {"cached_tokens": 0},
                "output_tokens": 1,
                "output_tokens_details": {"reasoning_tokens": 0},
                "total_tokens": 2,
            },
        }
        if status == "incomplete":
            response["incomplete_details"] = {"reason": "max_output_tokens"}
        if not request.get("stream"):
            return json.dumps(response).encode(), "application/json"
        events: list[tuple[str | None, object]] = []

        def emit(kind: str, **fields: object) -> None:
            events.append((kind, {"type": kind, "sequence_number": len(events), **fields}))

        # The opening event describes a response still in progress: how it
        # ended comes only with the closing event.
        opening = {k: v for k, v in response.items() if k != "incomplete_details"}
        emit("response.created", response={**opening, "status": "in_progress", "output": []})
        for index, item in enumerate(output):
            if item["type"] == "function_call":
                emit(
                    "response.output_item.added", output_index=index, item={**item, "arguments": ""}
                )
                emit(
                    "response.function_call_arguments.delta",
                    output_index=index,
                    item_id=item["id"],
                    delta=item["arguments"],
                )
                emit(
                    "response.function_call_arguments.done",
                    output_index=index,
                    item_id=item["id"],
                    arguments=item["arguments"],
                )
            else:
                emit(
                    "response.output_item.added",
                    output_index=index,
                    item={**item, "status": "in_progress", "content": []},
                )
                part: Json = {"type": "output_text", "text": "", "annotations": []}
                ids: Json = {"output_index": index, "item_id": item["id"], "content_index": 0}
                emit("response.content_part.added", **ids, part=part)
                text = item["content"][0]["text"]
                emit("response.output_text.delta", **ids, delta=text)
                emit("response.output_text.done", **ids, text=text)
                emit("response.content_part.done", **ids, part={**part, "text": text})
            emit("response.output_item.done", output_index=index, item=item)
        emit(f"response.{status}", response=response)
        return _sse(events), "text/event-stream"

    # -- Anthropic Messages --------------------------------------------

    def messages(self, request: Json) -> tuple[bytes, str]:
        message, events = self._messages(request, "messages")
        if not request.get("stream"):
            return json.dumps(message).encode(), "application/json"
        return _sse(events), "text/event-stream"

    def _messages(
        self, request: Json, api: str
    ) -> tuple[Json, list[tuple[str | None, object]]]:
        """A Messages reply: the message and, for a streaming request, its
        events. api names the reply in the capture export: InvokeModel
        answers a Messages body too."""
        parsed, places = _messages_results(request)
        first = self.tools.results(parsed)
        self._remember(request)
        n = self._next()
        model = _model(request)
        messages = [_obj(m) for m in _list(request.get("messages"))]

        def answers(message: Json) -> bool:
            return any(_obj(b).get("type") == "tool_result" for b in _list(message.get("content")))

        # Tool results come back in a user message, so a turn starts at the
        # last user message that answers no tool call.
        last_user = max(
            (i for i, m in enumerate(messages) if m.get("role") == "user" and not answers(m)),
            default=-1,
        )
        answered = any(answers(m) for m in messages[last_user + 1 :])
        tools = _messages_tools(request)
        choice = _obj(request.get("tool_choice")).get("type")
        offered = _callable(tools)
        self._seen(offered, tools, places, first)
        reply = self._reply(model, offered, not answered and choice != "none")
        content: list[Json] = [] if reply.text is None else [{"type": "text", "text": reply.text}]
        content += [
            {
                "type": "tool_use",
                "id": self._issue(f"toolu_mock_{n}_{i}", name, reply.mark(i), offered),
                "name": name,
                "input": value if isinstance(value, dict) else {},
            }
            for i, (name, value) in enumerate(reply.calls)
        ]
        stop = STOP_REASONS[reply.finish]
        made = [(b["id"], b["name"], json.dumps(b["input"])) for b in content if "input" in b]
        self._replied(api, f"msg_mock_{n}", request, stop, reply, made)
        usage = {"input_tokens": 1, "output_tokens": 1}
        message: Json = {
            "id": f"msg_mock_{n}",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": content,
            "stop_reason": stop,
            "stop_sequence": None,
            "usage": usage,
        }
        events: list[tuple[str | None, object]] = []
        if not request.get("stream"):
            return message, events

        def emit(kind: str, **fields: object) -> None:
            events.append((kind, {"type": kind, **fields}))

        emit("message_start", message={**message, "content": [], "stop_reason": None})
        emit("ping")
        for index, block in enumerate(content):
            if block["type"] == "tool_use":
                start: Json = {**block, "input": {}}
                delta: Json = {
                    "type": "input_json_delta",
                    "partial_json": json.dumps(block["input"]),
                }
            else:
                start = {"type": "text", "text": ""}
                delta = {"type": "text_delta", "text": block["text"]}
            emit("content_block_start", index=index, content_block=start)
            emit("content_block_delta", index=index, delta=delta)
            emit("content_block_stop", index=index)
        emit("message_delta", delta={"stop_reason": stop, "stop_sequence": None}, usage=usage)
        emit("message_stop")
        return message, events

    # -- Amazon Bedrock Runtime ----------------------------------------

    def converse(self, request: Json, model: str, stream: bool) -> tuple[bytes, str]:
        """Converse and ConverseStream: the model is the one in the URL."""
        parsed, places = _converse_results(request)
        first = self.tools.results(parsed)
        self._remember(request)
        n = self._next()
        messages = [_obj(m) for m in _list(request.get("messages"))]

        def answers(message: Json) -> bool:
            return any("toolResult" in _obj(b) for b in _list(message.get("content")))

        last_user = max(
            (i for i, m in enumerate(messages) if m.get("role") == "user" and not answers(m)),
            default=-1,
        )
        answered = any(answers(m) for m in messages[last_user + 1 :])
        tools = _converse_tools(request)
        offered = _callable(tools)
        self._seen(offered, tools, places, first)
        reply = self._reply(model, offered, not answered)
        content: list[Json] = [] if reply.text is None else [{"text": reply.text}]
        content += [
            {
                "toolUse": {
                    "toolUseId": self._issue(f"tooluse_mock_{n}_{i}", name, reply.mark(i), offered),
                    "name": name,
                    "input": value if isinstance(value, dict) else {},
                }
            }
            for i, (name, value) in enumerate(reply.calls)
        ]
        stop = STOP_REASONS[reply.finish]
        made = [
            (u["toolUseId"], u["name"], json.dumps(u["input"]))
            for u in (b["toolUse"] for b in content if "toolUse" in b)
        ]
        self._replied("converse", f"converse_mock_{n}", {"stream": stream}, stop, reply, made)
        usage = {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2}
        metrics = {"latencyMs": 1}
        if not stream:
            body = {
                "output": {"message": {"role": "assistant", "content": content}},
                "stopReason": stop,
                "usage": usage,
                "metrics": metrics,
            }
            return json.dumps(body).encode(), "application/json"
        events: list[tuple[str, object]] = [("messageStart", {"role": "assistant"})]
        for index, block in enumerate(content):
            if "toolUse" in block:
                use = block["toolUse"]
                start: Json = {"toolUseId": use["toolUseId"], "name": use["name"]}
                events.append(
                    ("contentBlockStart", {"contentBlockIndex": index, "start": {"toolUse": start}})
                )
                delta: Json = {"toolUse": {"input": json.dumps(use["input"])}}
            else:
                delta = {"text": block["text"]}
            events.append(("contentBlockDelta", {"contentBlockIndex": index, "delta": delta}))
            events.append(("contentBlockStop", {"contentBlockIndex": index}))
        events.append(("messageStop", {"stopReason": stop}))
        events.append(("metadata", {"usage": usage, "metrics": metrics}))
        return _event_stream(events), EVENT_STREAM

    def invoke(self, request: Json, model: str, stream: bool) -> tuple[bytes, str]:
        """InvokeModel and InvokeModelWithResponseStream for a Claude body:
        a Messages request whose model and streaming come from the URL. A
        stream is a `chunk` event per Messages event, each holding that
        event's JSON in base64."""
        message, events = self._messages({**request, "model": model, "stream": stream}, "invoke")
        if not stream:
            return json.dumps(message).encode(), "application/json"
        chunks = [
            ("chunk", {"bytes": base64.b64encode(json.dumps(data).encode()).decode("ascii")})
            for _, data in events
        ]
        return _event_stream(chunks), EVENT_STREAM

    # -- Embeddings and Models -----------------------------------------

    def embeddings(self, request: Json) -> tuple[bytes, str]:
        raw = request.get("input", "")
        inputs = cast(list[Any], raw) if isinstance(raw, list) else [raw]
        as_base64 = request.get("encoding_format") == "base64"
        data: list[Json] = []
        for i, _ in enumerate(inputs):
            vector = [round(0.1 * (i + 1), 1)] * EMBEDDING_DIMENSIONS
            embedding: object = (
                base64.b64encode(struct.pack(f"<{len(vector)}f", *vector)).decode()
                if as_base64
                else vector
            )
            data.append({"object": "embedding", "index": i, "embedding": embedding})
        model = _model(request)
        body = {
            "object": "list",
            "data": data,
            "model": model,
            "usage": {"prompt_tokens": 1, "total_tokens": 1},
        }
        return json.dumps(body).encode(), "application/json"

    def model(self, name: str) -> tuple[bytes, str]:
        body = {"id": name, "object": "model", "created": CREATED, "owned_by": "mock"}
        return json.dumps(body).encode(), "application/json"

    def models(self) -> tuple[bytes, str]:
        body = {"object": "list", "data": [json.loads(self.model(MODEL)[0])]}
        return json.dumps(body).encode(), "application/json"
