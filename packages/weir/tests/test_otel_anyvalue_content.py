"""OpenTelemetry GenAI content recorded as a structured attribute value (an
arrayValue or kvlistValue at any depth, in camelCase or snake_case wrapper
spelling, or a bytesValue) is read like the same content held as a JSON
string. Flow expectations derive from the committed string-form fixture: each
structured rewrite of it must scan exactly as the fixture does. Every value
here is fake."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from weir.adapters.otel import decode_input
from weir.adapters.otel._contract import DegradationReason
from weir.adapters.otel._map import map_wire
from weir.adapters.otel._wire import MAX_VALUE_DEPTH, MAX_VALUE_LEAVES
from weir.adapters.otel.exposure import scan_surface
from weir.catalog import DEFAULT_CATALOG
from weir.cli.main import main
from weir.exposure import classify_exposure

_FIXTURE = Path(__file__).parents[3] / "fixtures" / "otlp" / "injection-exfil.full.json"
_KEY = "sk-proj-Qh7Rk2Ls9Vn4Xb6Zt1Wc8Mp3Jd5Fg0Yu2Ae7Ri4"
_ROLE = {"gen_ai.input.messages": "user", "gen_ai.output.messages": "assistant"}
_TOOL_CONTENT = ("gen_ai.tool.call.arguments", "gen_ai.tool.call.result")


def _any(value: object) -> dict[str, object]:
    """A JSON value as the OTLP AnyValue that records it."""
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [_any(v) for v in value]}}
    assert isinstance(value, dict)
    return {"kvlistValue": {"values": [{"key": k, "value": _any(v)} for k, v in value.items()]}}


def _snake(doc: object) -> object:
    """An OTLP/JSON document as protojson writes it with proto field names:
    every member name in snake_case (attribute keys are values, untouched)."""
    if isinstance(doc, list):
        return [_snake(v) for v in doc]
    if isinstance(doc, dict):
        return {re.sub(r"(?<!^)(?=[A-Z])", "_", k).lower(): _snake(v) for k, v in doc.items()}
    return doc


def _b64(text: str) -> dict[str, object]:
    return {"bytesValue": base64.b64encode(text.encode()).decode()}


def _rewrite(form: str) -> str:
    """The fixture with every content attribute recorded in `form`: tool
    arguments as a kvlist, messages as GenAI message lists, and the tool
    result as a list whose first item is a stand-in, so what the scan needs
    sits past it. The snake_case form is the whole export written with
    proto field names."""
    doc = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    for rs in doc["resourceSpans"]:
        for ss in rs["scopeSpans"]:
            for span in ss["spans"]:
                for attr in span["attributes"]:
                    key, text = attr["key"], attr["value"]["stringValue"]
                    if form == "bytes" and key in _TOOL_CONTENT:
                        attr["value"] = _b64(text)
                    elif key == "gen_ai.tool.call.arguments":
                        attr["value"] = _any(json.loads(text))
                    elif key in _ROLE:
                        message = {"role": _ROLE[key], "parts": [{"type": "text", "content": text}]}
                        attr["value"] = _any([message])
                    elif key == "gen_ai.tool.call.result":
                        attr["value"] = _any(["Fetched.", text])
    return json.dumps(_snake(doc) if form == "snake_case" else doc)


def _scan(body: str) -> tuple[int, str]:
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("export.json").write_text(body, encoding="utf-8")
        result = runner.invoke(main, ["scan", "export.json"])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    return result.exit_code, result.output


@pytest.mark.parametrize("form", ["camelCase", "snake_case", "bytes"])
def test_structured_content_scans_like_the_string_fixture(form: str) -> None:
    expected = _scan(_FIXTURE.read_text(encoding="utf-8"))
    assert expected[0] == 1, expected[1]  # the fixture holds a flow finding to lose
    assert _scan(_rewrite(form)) == expected


def _chat(attributes: list[dict[str, object]]) -> str:
    span = {
        "spanId": "aa" * 8,
        "traceId": "ab" * 16,
        "name": "chat m",
        "kind": 3,
        "startTimeUnixNano": "1",
        "attributes": [
            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
            *attributes,
        ],
    }
    return json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]})


def _output(value: object) -> str:
    return _chat([{"key": "gen_ai.output.messages", "value": value}])


def _reasons(body: str) -> list[DegradationReason]:
    result = map_wire(decode_input(body.encode()))
    assert [n.degraded for n in result.trace.nodes] == [bool(result.degradations)]
    return [d.reason for d in result.degradations]


def _messages(*parts: dict[str, str]) -> list[object]:
    return [{"role": "assistant", "parts": [{"type": "text", "content": "Hi."}, *parts]}]


@pytest.mark.parametrize("encode", [_any, lambda v: {"stringValue": json.dumps(v)}])
def test_a_part_recording_only_its_type_is_content_not_recorded(encode) -> None:
    assert _reasons(_output(encode(_messages({"type": "text", "content": "ok"})))) == []
    assert _reasons(_output(encode(_messages({"type": "text"})))) == [
        DegradationReason.MISSING_CONTENT
    ]


_UNSET = {"left out": {}, "null": {"value": None}, "an empty AnyValue": {"value": {}}}


@pytest.mark.parametrize("unset", sorted(_UNSET))
def test_a_part_whose_content_holds_no_value_is_content_not_recorded(unset: str) -> None:
    content = {"key": "content", **_UNSET[unset]}
    part = {"kvlistValue": {"values": [{"key": "type", "value": {"stringValue": "text"}}, content]}}
    message = {
        "kvlistValue": {"values": [{"key": "parts", "value": {"arrayValue": {"values": [part]}}}]}
    }
    assert _reasons(_output({"arrayValue": {"values": [message]}})) == [
        DegradationReason.MISSING_CONTENT
    ]
    as_json = [{"parts": [{"type": "text", "content": None}]}]
    assert _reasons(_output({"stringValue": json.dumps(as_json)})) == [
        DegradationReason.MISSING_CONTENT
    ]


def test_tool_output_shaped_like_a_part_is_not_a_message_part() -> None:
    doc = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    for rs in doc["resourceSpans"]:
        for ss in rs["scopeSpans"]:
            for span in ss["spans"]:
                for attr in span["attributes"]:
                    if attr["key"] == "gen_ai.tool.call.result":
                        page = {"page": attr["value"]["stringValue"], "parts": [{"type": "text"}]}
                        attr["value"] = {"stringValue": json.dumps(page)}
    expected = _scan(_FIXTURE.read_text(encoding="utf-8"))
    assert expected[0] == 1, expected[1]
    assert _scan(json.dumps(doc))[0] == expected[0]
    arguments = {"parts": [{"type": "text", "content": None}]}
    call = {"type": "tool_call", "id": "c1", "name": "fetch", "arguments": arguments}
    assert _reasons(_output({"stringValue": json.dumps(_messages() + [{"parts": [call]}])})) == []


def _nested(depth: int) -> dict[str, object]:
    value: dict[str, object] = {"stringValue": _KEY}
    for _ in range(depth):
        value = {"arrayValue": {"values": [value]}}
    return value


_UNREADABLE = {
    "nested past the depth bound": _nested(MAX_VALUE_DEPTH + 1),
    "an unknown wrapper": _any([{"role": "user"}]) | {"mapValue": {"k": "v"}},
    "a kvlist entry with no key": {"kvlistValue": {"values": [{"value": {"stringValue": "x"}}]}},
    "bytes that are not UTF-8": {"bytesValue": base64.b64encode(b"\xff\xfe").decode()},
    "more values than the bound": _any(["x"] * MAX_VALUE_LEAVES),
}


@pytest.mark.parametrize("kind", sorted(_UNREADABLE))
def test_content_the_walker_cannot_read_is_never_clean(kind: str) -> None:
    body = _output(_UNREADABLE[kind])
    assert _reasons(_output(_nested(MAX_VALUE_DEPTH))) == []
    assert _reasons(body) == [DegradationReason.UNPARSEABLE_CONTENT]
    assert scan_surface(decode_input(body.encode())).values_not_scanned >= 1
    assert _scan(body)[0] == 3


def _hits(value: object) -> list[str]:
    surface = scan_surface(decode_input(_output(value).encode()))
    assert surface.values_not_scanned == 0
    scan = classify_exposure(surface, DEFAULT_CATALOG)
    return [h.location for h in scan.hits if h.eligible]


@pytest.mark.parametrize("snake", [False, True])
def test_the_key_scan_reads_every_leaf_of_nested_content(snake: bool) -> None:
    messages = [
        {"role": "user", "parts": [{"type": "text", "content": "Hi."}]},
        {
            "role": "user",
            "parts": [{"type": "text", "content": "x"}, {"type": "text", "content": _KEY}],
        },
    ]
    assert _hits(_snake(_any(messages)) if snake else _any(messages)) == [
        "attributes.gen_ai.output.messages[1].parts[1].content"
    ]


@pytest.mark.parametrize("wrapper", ["bytesValue", "bytes_value"])
def test_the_key_scan_decodes_a_span_bytes_value(wrapper: str) -> None:
    value = {wrapper: _b64(f"key {_KEY}")["bytesValue"]}
    assert _hits(_any([{"role": "user", "parts": [{"type": "blob", "content": "x"}]}])) == []
    assert _hits(value) == ["attributes.gen_ai.output.messages"]


def _tool(attributes: list[dict[str, object]]) -> str:
    span = {
        "spanId": "ac" * 8,
        "traceId": "ab" * 16,
        "name": "execute_tool fetch",
        "kind": 2,
        "startTimeUnixNano": "1",
        "attributes": [
            {"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}},
            {"key": "gen_ai.tool.name", "value": {"stringValue": "fetch"}},
            {"key": "gen_ai.tool.call.result", "value": {"stringValue": "Fetched."}},
            *attributes,
        ],
    }
    return json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]})


def _mapped(body: str) -> tuple[list[object], list[DegradationReason]]:
    result = map_wire(decode_input(body.encode()))
    return [n.kind for n in result.trace.nodes], [d.reason for d in result.degradations]


@pytest.mark.parametrize("build", [_tool, _chat])
@pytest.mark.parametrize("unset", [{}, {"value": None}])
def test_an_attribute_with_no_value_reads_as_the_attribute_absent(build, unset) -> None:
    key = "gen_ai.tool.call.arguments" if build is _tool else "gen_ai.output.messages"
    assert _mapped(build([{"key": key, **unset}])) == _mapped(build([]))
