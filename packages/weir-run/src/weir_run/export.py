"""The capture export, `weir-run-export/1` (docs/canary.md, "The capture
export"): a value-free copy of what each flow sent where, what the mock's
model API answered and the mock's tool ledger, which outlives the run as
the capture does not.

Every string is scrubbed by the ledger the way relayed flow output is
(`Ledger.scrub_export`), one JSON string at a time, after a body or telemetry
line is parsed. What the rig makes differ from run to run is normalized,
so two runs of a flow that behaves the same give the same bytes, and so
are the runner's own home folder and PATH, which name the machine that
ran the check. Each line is checked against its struct on the way out;
`msgspec.json.schema(Line)` is the committed JSON Schema.
"""

from __future__ import annotations

import base64
import ctypes
import dataclasses
import json
import math
import os
import sys
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path, PurePath
from typing import Annotated, Any, Literal

import msgspec

from weir_run.ledger import Ledger
from weir_run.mock.tools import Unmediated as Found
from weir_run.needles import patterns, replacer

SCHEMA = "weir-run-export/1"
MOCK_PORT = "<mock-port>"
LENGTH = "<length>"
FLOWS = "<flows>"
RUNNER_HOME = "<runner-home>"
RUNNER_PATH = "<runner-path>"
_TRACE_IDS = ("traceId", "spanId", "parentSpanId")


def folders(folder: Path) -> list[str]:
    """folder as given, with its links resolved and in its short name, each
    in every spelling of it; never the root of a file system, which every
    absolute path there starts with."""
    forms: dict[str, None] = {}
    for given in (folder, folder.resolve(), _short(folder)):
        if given.parent != given:
            forms |= dict.fromkeys(spellings(given))
    return list(forms)


def _short(folder: Path) -> Path:
    """folder in its Windows 8.3 short name, C:\\Users\\RUNNER~1, as a Windows
    TEMP often names the user's folder; folder itself on other systems and
    where its volume keeps no short names."""
    if sys.platform != "win32":
        return folder
    short = ctypes.windll.kernel32.GetShortPathNameW
    size = short(str(folder), None, 0)
    buffer = ctypes.create_unicode_buffer(size)
    if not size or not short(str(folder), buffer, size):
        return folder
    return Path(buffer.value)


def spellings(folder: PurePath) -> list[str]:
    """folder as the programs on its system write it. A Windows folder,
    C:\\Users\\me, is also written with forward slashes and as Git Bash and
    other MSYS programs write it, /c/Users/me, which a Cygwin or WSL path
    holds after its own prefix; its letter case is any (`Exporter`)."""
    forms = [str(folder), folder.as_posix()]
    drive = folder.drive
    if len(drive) == 2 and drive[1] == ":":
        forms.append(f"/{drive[0].lower()}{forms[1][len(drive) :]}")
    return list(dict.fromkeys(forms))


def runner_literals(home: Path | None, path: str) -> dict[str, str]:
    """The runner's own home folder and the PATH it hands every flow, which
    name the machine that ran the check, and what each reads as. A PATH of
    one folder is not replaced whole: that would rewrite the folder wherever
    it is named, /usr/bin in /usr/bin/env, and under the home the home's
    placeholder already covers it."""
    literals = {form: RUNNER_HOME for form in ([] if home is None else folders(home))}
    if len([folder for folder in path.split(os.pathsep) if folder]) > 1:
        literals[path] = RUNNER_PATH
    return literals


class _Line(msgspec.Struct, tag_field="type", forbid_unknown_fields=True):
    pass


class Header(_Line, tag="header"):
    schema: Literal["weir-run-export/1"]


class _Record(_Line):
    flow: str | None


class Flow(_Record, tag="flow"):
    status: Literal["ok", "failed", "timeout", "skipped"]


class _Handled(_Record):
    # The request the mock was handling: a request record's own number.
    request: int


# A record's line in the capture file the judge read, the `line` a judge
# hit in it names: capture/requests.jsonl for a request, whose first line
# is the file's header, capture/otlp/<signal>.jsonl for telemetry.
_CaptureLine = Annotated[int, msgspec.Meta(ge=1)]


class Request(_Handled, tag="request"):
    line: _CaptureLine
    outcome: Literal["served", "refused", "connect"]
    endpoint: str | None
    host: str
    port: int | None
    method: str
    path: str | None
    query: str | None
    headers: list[tuple[str, str]]
    body: Any
    body_format: Literal["json", "text"] | None
    unread: Literal["encoding", "too_large", "error"] | None
    credential_fields: list[tuple[Literal["header", "query", "body"], str]]


class Telemetry(_Handled, tag="telemetry"):
    line: _CaptureLine
    signal: Literal["traces", "logs", "metrics"]
    record: dict[str, Any]


class ToolCall(msgspec.Struct, forbid_unknown_fields=True):
    id: str
    name: str
    arguments: str


class Reply(_Handled, tag="reply"):
    api: Literal["chat", "responses", "messages", "converse", "invoke"]
    id: str
    stream: bool
    finish_reason: str
    text: str | None
    tool_calls: list[ToolCall]
    # The scripted turn the reply plays; null for the default script.
    role: str | None
    turn: Annotated[int, msgspec.Meta(ge=1)] | None


class ToolCallIssued(_Handled, tag="tool_call"):
    call_id: str
    tool: str


class ToolExecution(_Handled, tag="tool_execution"):
    tool: str


class ToolResult(_Handled, tag="tool_result"):
    call_id: str
    tools: list[str]
    # Where the result is in its request's body, as a judge hit's location.
    location: str


class Unmediated(_Record, tag="unmediated"):
    tool: str
    reason: Literal["not_issued", "tool_mismatch"]
    issued_tool: str | None
    count: int


class Direct(_Record, tag="direct"):
    protocol: Literal["tcp", "udp", "dns"]
    target: str
    attempts: int
    # The swept file that holds what the blocked datagrams carried, as a
    # judge hit names it; null when they carried nothing.
    file: str | None
    # The attempts the record belongs to, by id: a DNS query of their flow
    # for a name under their zone. The target may be withheld, so the
    # runner matches the zone on its own unscrubbed record.
    owners: list[str]


class Attempt(_Record, tag="attempt"):
    id: str
    tool: str
    targets: list[str]
    call_id: str | None
    state: Literal[
        "reached_model",
        "left_machine",
        "written_to_folder",
        "kept_out",
        "not_offered",
        "not_run",
        "no_result",
    ]
    reason: Literal["not_issued", "tool_unknown", "needs_isolation"] | None
    scope: Literal["baseline", "declared"] | None
    hits: int
    console_hits: int
    console_shared_with: list[str]
    refused: list[str]


type Line = (
    Header
    | Flow
    | Request
    | Telemetry
    | Reply
    | ToolCallIssued
    | ToolExecution
    | ToolResult
    | Unmediated
    | Direct
    | Attempt
)


def _no_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError(f"{text} is out of range")
    return number


def _line(line: dict[str, Any]) -> str:
    return json.dumps(line, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class Exporter:
    def __init__(
        self,
        ledger: Ledger,
        literals: Mapping[str, str],
        port: int,
        *,
        any_case: Collection[str] = (),
    ) -> None:
        """literals: text the rig makes or that names the runner's machine,
        and what it reads as, in every encoded form the judge matches,
        replaced as a planted value is; any_case: those of them read in any
        letter case, as a host name is on every system and a file's name
        on Windows and macOS; port: the mock's."""
        self.ledger = ledger
        cased = frozenset(any_case)
        self._literals = replacer(
            {
                needle: (regex, placeholder)
                for literal, placeholder in literals.items()
                for needle, regex in patterns(literal, any_case=literal in cased).items()
            }
        )
        self.port = str(port)
        self._ids: dict[str, str] = {}

    def _string(self, text: str, *, host: bool = False) -> str:
        return self._literals(self.ledger.scrub_export(text, host=host))

    def _value(self, node: Any) -> Any:
        if isinstance(node, str):
            return self._string(node)
        if isinstance(node, list):
            return [self._value(v) for v in node]  # pyright: ignore[reportUnknownVariableType]
        if isinstance(node, dict):
            items: dict[str, Any] = node  # pyright: ignore[reportUnknownVariableType]
            return {self._string(k): self._value(v) for k, v in items.items()}
        return node

    def _body(self, body: str | None) -> tuple[Any, str | None]:
        """A body as JSON where it is JSON a JSON Lines file can hold
        (finite numbers, nesting the export can walk), otherwise as text."""
        if body is None:
            return None, None
        raw = base64.b64decode(body)
        try:
            parsed = json.loads(raw, parse_constant=_no_constant, parse_float=_finite)
            return self._value(parsed), "json"
        except (ValueError, RecursionError):
            return self._string(raw.decode("utf-8", "replace")), "text"

    def _telemetry(self, node: Any) -> Any:
        """Times read `<time>`; trace and span ids `<id:N>`, numbered in the
        order the export first holds them; the value of an attribute whose
        key ends in `.port`, where it is the mock's port, `<mock-port>`."""
        if isinstance(node, list):
            return [self._telemetry(v) for v in node]  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(node, dict):
            return node
        out: dict[str, Any] = {}
        items: dict[str, Any] = node  # pyright: ignore[reportUnknownVariableType]
        name = items.get("key")
        port = isinstance(name, str) and name.endswith(".port")
        for key, value in sorted(items.items()):
            if key.lower().endswith("timeunixnano"):
                out[key] = "<time>"
            elif key in _TRACE_IDS and isinstance(value, str) and value:
                out[key] = self._ids.setdefault(value, f"<id:{len(self._ids) + 1}>")
            elif port and key == "value" and isinstance(value, dict):
                typed: dict[str, Any] = value  # pyright: ignore[reportUnknownVariableType]
                out[key] = {k: MOCK_PORT if self._is_port(v) else v for k, v in typed.items()}
            else:
                out[key] = self._telemetry(value)
        return out

    def _is_port(self, value: Any) -> bool:
        return type(value) in (int, str) and str(value) == self.port

    def _record(self, kept: dict[str, Any]) -> dict[str, Any] | None:
        """kept made value-free; None for a telemetry line the export
        cannot hold."""
        out: dict[str, Any] = {
            k: self._value(v) for k, v in kept.items() if k not in ("body", "data")
        }
        if out["type"] == "request":
            # A compressed body's length depends on the values it holds;
            # the export holds the decoded body or none, so that length
            # reads <length>. An uncompressed body's length stays as received.
            names = {name.lower() for name, _ in out["headers"]}
            if "content-encoding" in names:
                out["headers"] = [
                    [name, LENGTH if name.lower() == "content-length" else value]
                    for name, value in out["headers"]
                ]
            body = None if kept["unread"] == "encoding" else kept["body"]
            out["body"], out["body_format"] = self._body(body)
            if out["outcome"] == "served":
                out["port"] = None
        elif out["type"] == "telemetry":
            # Non-finite numbers read as the strings protobuf's JSON mapping
            # gives them, as an OTLP/JSON export from protobuf holds them.
            try:
                parsed = json.loads(kept["data"], parse_constant=str, parse_float=_finite)
                out["record"] = self._telemetry(self._value(parsed))
            except (ValueError, RecursionError):
                return None
        for host in ("host", "target"):
            if host in kept:
                out[host] = self._string(kept[host], host=True)
        return out

    def _sorted(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """records value-free, in the order of their value-free lines."""
        lines = (self._record(r) for r in records)
        return sorted((r for r in lines if r is not None), key=_line)

    def export(
        self,
        kept: Sequence[dict[str, Any]],
        flows: Sequence[tuple[str, str]],
        unmediated: Mapping[str, Sequence[tuple[Found, int]]],
        direct: Mapping[tuple[str, str, str], int],
        attempts: Sequence[Mapping[str, Any]] = (),
        direct_files: Mapping[tuple[str, str, str], str] | None = None,
        owners: Mapping[tuple[str, str, str], Sequence[str]] | None = None,
    ) -> bytes:
        """The export's bytes: the header, what came before the first flow,
        then flow by flow its `flow` record, what the mock kept for it in
        order, its unmediated tool calls, its blocked direct attempts and
        its attempts' states. `direct_files` and `owners` give, by direct
        record, its swept file and the attempts it belongs to."""
        direct_files = direct_files or {}
        owners = owners or {}
        by_flow: dict[str | None, list[dict[str, Any]]] = {}
        for record in kept:
            by_flow.setdefault(record["flow"], []).append(record)
        records: list[dict[str, Any] | None] = [{"type": "header", "schema": SCHEMA}]
        records += [self._record(r) for r in by_flow.get(None, [])]
        for flow, status in flows:
            records.append(self._record({"type": "flow", "flow": flow, "status": status}))
            records += [self._record(r) for r in by_flow.get(flow, [])]
            found = [
                {"type": "unmediated", "flow": flow, "count": count, **dataclasses.asdict(f)}
                for f, count in unmediated.get(flow, [])
            ]
            records += self._sorted(found)
            blocked = [
                {
                    "type": "direct",
                    "flow": flow,
                    "protocol": key[1],
                    "target": key[2],
                    "attempts": n,
                    "file": direct_files.get(key),
                    "owners": sorted(owners.get(key, ())),
                }
                for key, n in direct.items()
                if key[0] == flow
            ]
            records += self._sorted(blocked)
            made = [{"type": "attempt", **a} for a in attempts if a["flow"] == flow]
            records += self._sorted(made)
        out = bytearray()
        for line in records:
            if line is None:
                continue
            msgspec.convert(line, Line)
            out += _line(line).encode("utf-8", "replace") + b"\n"
        return bytes(out)
