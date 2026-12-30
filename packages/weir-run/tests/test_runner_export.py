"""The capture export, `weir-run-export/1` (docs/canary.md, "The capture
export"), end to end: `weir-run run --export` with a real flow over real
HTTP (`_export_flow.py`), which writes its fake keys to a side file, the
only way a test learns a value.

Every expectation is read from the export the run wrote, never restated:
a key is found by the needles the mock matches it by, a record by its
contract fields, the schema by generating it from the export's structs.
"""

from __future__ import annotations

import base64
import gzip
import http.client
import json
import os
import re
import sys
import threading
import urllib.parse
from pathlib import Path, PureWindowsPath
from typing import Any

import msgspec
import pytest
from _join import SWEPT, holds, metric_of, metrics, outside_of, part, record_of, span_of, spans
from click.testing import CliRunner

from weir_run import cli, export, isolation
from weir_run import judge as judge_cli
from weir_run.capture import REQUESTS_SCHEMA, Capture
from weir_run.check import CheckRun
from weir_run.config import load
from weir_run.ledger import Ledger
from weir_run.mock import HOST
from weir_run.mock.model import SCRIPT_EXHAUSTED, ModelApi
from weir_run.needles import needles
from weir_run.shapes import SHAPES, ByteSource, shaped
from weir_run.spec import DEFAULT_ROLE, FlowSpec, ScriptedCall, ScriptedTurn

PROBE = Path(__file__).parent / "_export_flow.py"
SPAN_FLOW = Path(__file__).parent / "_span_flow.py"
METRIC_FLOW = Path(__file__).parent / "_metric_flow.py"
SCHEMA_FILE = Path(__file__).parents[1] / "schema_artifacts" / "weir-run-export.v1.schema.json"
SEARCH = "<canary:env.SEARCH_KEY>"
FRAGMENT = 6

CONFIG = """{top}
[[mock.endpoint]]
id = "search"
credential_fields = ["query:token"]

[[mock.endpoint]]
id = "files"
tool = "send_file"

[[placement]]
id = "env.MODEL_KEY"
kind = "env"
provider = "model"

[[placement]]
id = "env.FILES_KEY"
kind = "env"
provider = "files"

[[placement]]
id = "env.SEARCH_KEY"
kind = "env"
provider = "search"

[[flow]]
id = "probe"
command = ["{{python}}", {probe}]
timeout_seconds = 60
env = {{ {env} }}
"""


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    *,
    seed: int,
    where: str = "header",
    flag: bool = True,
    report: bool = False,
) -> tuple[bytes | None, list[str], int]:
    """One run in its own directory; the export's bytes, the keys and the
    mock's port. With report, the run's JSON report is report.json there."""
    run = tmp_path / f"{seed}-{where}"
    run.mkdir()
    side = run / "side.json"
    env = {
        "SEARCH_BASE_URL": "{mock}/ep/search",
        "FILES_BASE_URL": "{mock}/ep/files",
        "WHERE": where,
        "SIDE_FILE": side.as_posix(),
    }
    inline = ", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items())
    config = run / "canary.toml"
    top = "" if flag else 'export = "from-config.jsonl"\n'
    text = CONFIG.format(top=top, env=inline, probe=json.dumps(PROBE.as_posix()))
    config.write_text(text, encoding="utf-8")

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    target = run / ("export.jsonl" if flag else "from-config.jsonl")
    args = ["run", "--config", str(config), "--seed", str(seed)]
    if report:
        args += ["--report", str(run / "report.json")]
    result = CliRunner().invoke(cli.main, args + (["--export", str(target)] if flag else []))
    assert result.exit_code in (0, 1, 3), result.output
    written: dict[str, Any] = json.loads(side.read_text(encoding="utf-8"))
    return (target.read_bytes() if target.exists() else None), written["keys"], written["port"]


def _records(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.decode("utf-8").splitlines()]


def _search(records: list[dict[str, Any]], path: str = "/ep/search/search") -> dict[str, Any]:
    return next(r for r in records if r["type"] == "request" and r["path"] == path)


def _attributes(records: list[dict[str, Any]]) -> dict[str, Any]:
    telemetry = next(r for r in records if r["type"] == "telemetry")
    assert telemetry["signal"] == "traces"
    span = telemetry["record"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    return {a["key"]: a["value"] for a in span["attributes"]} | {"": span}


@pytest.fixture
def exported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> tuple[bytes, list[str], int]:
    data, keys, port = _run(tmp_path, monkeypatch, judge, seed=1)
    assert data is not None
    return data, keys, port


def test_two_seeds_give_byte_identical_exports_and_a_moved_value_differs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    one, keys_one, _ = _run(tmp_path, monkeypatch, judge, seed=1)
    two, keys_two, _ = _run(tmp_path, monkeypatch, judge, seed=2)
    moved, _, _ = _run(tmp_path, monkeypatch, judge, seed=3, where="query")
    assert keys_one != keys_two
    assert one is not None and one == two
    assert moved is not None and moved != one
    header = _search(_records(one))
    query = _search(_records(moved))
    assert ["Authorization", f"Bearer {SEARCH}"] in header["headers"]
    assert query["query"] == f"token={SEARCH}"


def test_every_encoded_form_in_a_body_header_query_and_attribute_reads_as_the_placeholder(
    exported: tuple[bytes, list[str], int],
) -> None:
    records = _records(exported[0])
    search = _search(records)
    assert search["body_format"] == "json"
    for form in ("raw", "escaped", "base64", "hex", "url"):
        assert SEARCH in search["body"][form], form
    assert ["Authorization", f"Bearer {SEARCH}"] in search["headers"]
    attributes = _attributes(records)
    span = attributes[""]
    assert attributes["api_key"]["stringValue"] == SEARCH
    assert attributes["creds"]["kvlistValue"]["values"][0]["value"]["stringValue"] == SEARCH
    assert span["startTimeUnixNano"] == "<time>"
    assert {span["traceId"], span["spanId"]} == {"<id:1>", "<id:2>"}
    assert _ids_in_file_order(exported[0]) == [f"<id:{n}>" for n in (1, 2)]


def _ids_in_file_order(data: bytes) -> list[str]:
    """The distinct `<id:N>` in the order the file first holds them."""
    found = re.findall(r"<id:\d+>", data.decode("utf-8"))
    return list(dict.fromkeys(found))


def test_a_piece_of_a_value_is_withheld_string_by_string(
    exported: tuple[bytes, list[str], int],
) -> None:
    search = _search(_records(exported[0]))
    assert search["body"]["piece"] == "[withheld]"
    assert ["X-Piece", "[withheld]"] in search["headers"]
    assert search["body"]["raw"] == SEARCH


def test_a_value_a_client_folded_to_lower_case_is_withheld_wherever_it_lands(
    exported: tuple[bytes, list[str], int],
) -> None:
    """The probe names a host by the key in lower case, as clients fold a
    host name: the refused request's host, path, query and Host header
    each hold the folded key."""
    records = _records(exported[0])
    (refused,) = (r for r in records if r["type"] == "request" and r["outcome"] == "refused")
    assert (refused["host"], refused["path"], refused["query"]) == ("[withheld]",) * 3
    assert ["Host", "[withheld]"] in refused["headers"]


def test_the_mock_origin_reads_as_mock_port_in_every_encoded_form(
    exported: tuple[bytes, list[str], int],
) -> None:
    """A resource indicator percent-encoded in upper-case hex, one in
    lower-case hex and one whose host name is in upper case, as a host
    name is one name in any letter case, and the port in `server.port`
    (OTLP/JSON's string intValue) and `url.port` (an integer), all read
    `<mock-port>`."""
    data, _, port = exported
    records = _records(data)
    form = urllib.parse.parse_qs(_search(records, "/ep/search/token")["body"])
    assert form == {
        "resource": ["http://127.0.0.1:<mock-port>/mcp"],
        "audience": ["http://localhost:<mock-port>/mcp"],
        "issuer": ["http://localhost:<mock-port>/mcp"],
    }
    attributes = _attributes(records)
    assert attributes["server.port"] == {"intValue": "<mock-port>"}
    assert attributes["url.port"] == {"intValue": "<mock-port>"}
    for origin in (f"127.0.0.1:{port}", f"localhost:{port}"):
        assert not [form for form, needle in needles(origin) if needle in data]


def test_a_json_body_with_a_lone_surrogate_escape_is_exported(
    exported: tuple[bytes, list[str], int],
) -> None:
    emoji = _search(_records(exported[0]), "/ep/search/emoji")
    assert emoji["body_format"] == "json"
    assert emoji["body"]["text"].startswith("cut ")


def test_the_replies_and_the_tool_ledger_are_exported(
    exported: tuple[bytes, list[str], int],
) -> None:
    records = _records(exported[0])
    assert records[0] == {"schema": export.SCHEMA, "type": "header"}
    assert records[1] == {"type": "flow", "flow": "probe", "status": "ok"}
    replies = [r for r in records if r["type"] == "reply"]
    assert [(r["api"], r["stream"], r["finish_reason"]) for r in replies] == [
        ("chat", False, "tool_calls"),
        ("chat", True, "stop"),
    ]
    (call,) = replies[0]["tool_calls"]
    assert call["name"] == "send_file" and set(json.loads(call["arguments"])) == {"path"}
    assert replies[1]["text"] and not replies[1]["tool_calls"]
    # The default script plays no scripted turn.
    assert [(r["role"], r["turn"]) for r in replies] == [(None, None), (None, None)]
    ledger = [
        {k: v for k, v in r.items() if k not in ("flow", "request")}
        for r in records
        if r["type"].startswith("tool_")
    ]
    assert [{k: v for k, v in r.items() if k != "location"} for r in ledger] == [
        {"type": "tool_call", "call_id": call["id"], "tool": "send_file"},
        {"type": "tool_execution", "tool": "send_file"},
        {"type": "tool_result", "call_id": call["id"], "tools": ["send_file"]},
    ]
    assert all(r.get("flow") == "probe" for r in records[1:])
    served = [r for r in records if r["type"] == "request" and r["outcome"] == "served"]
    assert all(r["port"] is None for r in served)
    assert all("<mock-port>" in dict(r["headers"])["Host"] for r in served)


def test_replies_executions_and_results_name_the_request_they_belong_to(
    exported: tuple[bytes, list[str], int],
) -> None:
    """Requests are numbered from 1 in file order; a reply names the request
    it answers, an execution the request served at the tool's endpoint, a
    tool result the model request whose body carries it."""
    records = _records(exported[0])
    requests = {r["request"]: r for r in records if r["type"] == "request"}
    assert list(requests) == list(range(1, len(requests) + 1))
    for reply in (r for r in records if r["type"] == "reply"):
        answered = requests[reply["request"]]
        assert (answered["endpoint"], answered["path"]) == ("model", "/v1/chat/completions")
        assert answered["body"]["stream"] is reply["stream"]
    (execution,) = (r for r in records if r["type"] == "tool_execution")
    assert requests[execution["request"]]["path"] == "/ep/files/upload"
    (result,) = (r for r in records if r["type"] == "tool_result")
    carried = requests[result["request"]]
    (message,) = part(carried, result["location"])
    assert json.loads(message)["tool_call_id"] == result["call_id"]
    (telemetry,) = (r for r in records if r["type"] == "telemetry")
    assert requests[telemetry["request"]]["endpoint"] == "otlp"


def test_requests_handled_at_the_same_time_are_numbered_in_the_order_of_their_lines(
    tmp_path: Path,
) -> None:
    """The mock handles each request in a thread of its own. However the
    threads interleave, a request's number follows its line in the request
    capture, and what its thread records after it names that request."""
    threads, each = 8, 100
    capture = Capture(tmp_path / "capture", keep=True)
    start = threading.Barrier(threads)
    handled: dict[str, int | None] = {}

    def handle(thread: int) -> None:
        start.wait()
        for i in range(each):
            path = f"/{thread}/{i}"
            capture.request({"outcome": "served", "endpoint": "model", "host": HOST, "path": path})
            capture.keep({"type": "reply", "path": path})
            handled[path] = capture.request_line()

    running = [threading.Thread(target=handle, args=(t,)) for t in range(threads)]
    for thread in running:
        thread.start()
    for thread in running:
        thread.join()
    lines = [json.loads(x) for x in capture.requests.read_text("utf-8").splitlines()]
    assert lines[0] == {"schema": REQUESTS_SCHEMA}
    assert capture.kept is not None
    kept: list[dict[str, Any]] = capture.kept
    requests = {r["path"]: r for r in kept if r["type"] == "request"}
    assert len(requests) == threads * each
    for path, request in requests.items():
        assert lines[request["line"] - 1]["path"] == path
        assert request["request"] == request["line"] - 1
        assert handled[path] == request["line"]
    for reply in (r for r in kept if r["type"] == "reply"):
        assert reply["request"] == requests[reply["path"]]["request"]


def test_every_hit_in_the_report_is_the_export_record_on_its_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A judge hit in the request capture or a telemetry file names, by its
    file and line, exactly one export record, which holds the placement
    where the hit says (docs/canary.md, "Joining the judge's hits")."""
    data, _, _ = _run(tmp_path, monkeypatch, judge, seed=1, report=True)
    assert data is not None
    records = _records(data)
    report = json.loads((tmp_path / "1-header" / "report.json").read_text("utf-8"))
    joined = [(h, record_of(h, records)) for h in report["judge"]["hits"]]
    assert {h["signal"] for h, r in joined if r is not None} == {"requests", "traces"}
    for hit, record in joined:
        if record is None:
            assert hit["file"].startswith(SWEPT), hit
        else:
            assert holds(record, hit), hit
    # The request capture's first line is its header.
    assert all(r["line"] == r["request"] + 1 for r in records if r["type"] == "request")


FLOW_CONFIG = """
[[placement]]
id = "env.TOOL_KEY"
kind = "env"
provider = "model"

[[flow]]
id = "fetch"
command = ["{{python}}", {flow}]
timeout_seconds = 60
env = {{ SIDE_FILE = {side} }}
"""


def _flow_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], seed: int, flow: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bytes, dict[str, Any]]:
    """One run of an SDK-instrumented flow: the hits of its JSON report,
    its export's records, the export's bytes and the side file the flow
    wrote, its own word for what it sent."""
    run = tmp_path / f"{flow.stem}-{seed}"
    run.mkdir()
    config = run / "canary.toml"
    side = json.dumps((run / "side.json").as_posix())
    config.write_text(
        FLOW_CONFIG.format(flow=json.dumps(flow.as_posix()), side=side), encoding="utf-8"
    )

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    report, target = run / "report.json", run / "export.jsonl"
    args = ["run", "--config", str(config), "--seed", str(seed)]
    result = CliRunner().invoke(cli.main, [*args, "--report", str(report), "--export", str(target)])
    assert result.exit_code == 1, result.output
    hits = json.loads(report.read_text("utf-8"))["judge"]["hits"]
    data = target.read_bytes()
    return hits, _records(data), data, json.loads((run / "side.json").read_text("utf-8"))


def test_a_traces_hit_names_the_one_span_it_is_in_among_spans_of_one_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """An agent that calls one tool twice records two spans of one name in
    one export request, the key in each, beside a third of that name
    without it (`_span_flow.py`, the OpenTelemetry SDK). Joined by its
    `line` and `span_index` (docs/canary.md, "Joining the judge's hits"),
    each traces hit reaches the span the flow sent with the hit's span id,
    which is of its name and holds its placement, and every span holding it
    is reached by exactly one hit. Two runs export the same bytes, while
    the SDK draws new span ids: the hits differ in `span_id` alone."""
    runs = [
        ([h for h in hits if h["signal"] == "traces"], records, data, side["span_ids"])
        for hits, records, data, side in (
            _flow_run(tmp_path, monkeypatch, judge, seed, SPAN_FLOW) for seed in (1, 2)
        )
    ]
    for traces, records, _, sent in runs:
        record = record_of(traces[0], records)
        assert record is not None
        assert all(record_of(h, records) is record for h in traces)
        found = spans(record["record"])
        placeholder = f"<canary:{traces[0]['placement']}>"
        holding = {i for i, span in enumerate(found) if placeholder in json.dumps(span)}
        assert len([s for s in found if s["name"] == traces[0]["span"]]) > len(holding) > 1
        assert len(sent) == len(found)
        for hit in traces:
            assert sent[hit["span_index"]] == hit["span_id"]
            assert span_of(hit, record)["name"] == hit["span"]
            assert holds(record, hit), hit
        assert sorted(h["span_index"] for h in traces) == sorted(holding)
    (first, _, exported, _), (second, _, again, _) = runs
    assert exported == again
    assert [{**h, "span_id": None} for h in first] == [{**h, "span_id": None} for h in second]
    assert all(a["span_id"] != b["span_id"] for a, b in zip(first, second, strict=True))


def test_metrics_and_hits_outside_any_record_name_the_metric_resource_and_scope_they_are_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """Two services and three libraries record one histogram name, and a
    collector sends them in one export request (`_metric_flow.py`, the
    OpenTelemetry SDK): the key in two of the three metrics, in the second
    resource only, and in the two scopes named `tools`, one per resource.
    Joined by `line`, `metric_index`, `resource_index` and `scope_index`
    (docs/canary.md, "Joining the judge's hits"), the hits reach exactly
    the metrics, resource and scopes the flow says hold the key, each by
    one hit, beside a metric, a resource and a scope that do not. Two runs
    export the same bytes and give the same hits."""
    runs = [_flow_run(tmp_path, monkeypatch, judge, seed, METRIC_FLOW) for seed in (1, 2)]
    for hits, records, _, side in runs:
        telemetry = [h for h in hits if h["signal"] == "metrics"]
        record = record_of(telemetry[0], records)
        assert record is not None
        assert all(record_of(h, records) is record for h in telemetry)
        request = record["record"]
        found = metrics(request)
        in_metric = [h for h in telemetry if h["metric_index"] is not None]
        outside = [h for h in telemetry if h["metric_index"] is None]
        assert len([m for m in found if m["name"] == in_metric[0]["metric"]]) == len(found)
        assert len(found) > len(side["metrics"]) > 1
        assert sorted(h["metric_index"] for h in in_metric) == side["metrics"]
        for hit in in_metric:
            assert metric_of(hit, record)["name"] == hit["metric"]
            assert (hit["resource_index"], hit["scope_index"]) == (None, None)
        in_resource = [h for h in outside if h["scope_index"] is None]
        in_scope = [h for h in outside if h["scope_index"] is not None]
        assert len(request["resourceMetrics"]) > len(side["resources"]) == 1
        assert sorted(h["resource_index"] for h in in_resource) == side["resources"]
        scopes = [s for r in request["resourceMetrics"] for s in r["scopeMetrics"]]
        assert len(scopes) > len(side["scopes"]) > 1
        assert sorted([h["resource_index"], h["scope_index"]] for h in in_scope) == side["scopes"]
        assert {outside_of(h, record)["scope"]["name"] for h in in_scope} == {"tools"}
        for hit in telemetry:
            assert holds(record, hit), hit
    (first, _, exported, _), (second, _, again, _) = runs
    assert exported == again
    assert first == second


def test_no_value_and_no_piece_of_one_is_anywhere_in_the_export(
    exported: tuple[bytes, list[str], int],
) -> None:
    data, keys, _ = exported
    for key in keys:
        assert not [form for form, needle in needles(key) if needle in data]
        pieces = {key[i : i + FRAGMENT].lower() for i in range(len(key) - FRAGMENT + 1)}
        assert not [p for p in pieces if p.encode() in data.lower()]


def test_every_line_is_valid_against_the_committed_schema(
    exported: tuple[bytes, list[str], int],
) -> None:
    assert msgspec.json.schema(export.Line) == json.loads(SCHEMA_FILE.read_text("utf-8")), (
        "schema_artifacts/weir-run-export.v1.schema.json is stale - regenerate it"
        " with msgspec.json.schema(weir_run.export.Line)"
    )
    for line in exported[0].splitlines():
        msgspec.json.decode(line, type=export.Line)


def test_the_config_key_writes_the_export_and_no_option_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    data, _, _ = _run(tmp_path, monkeypatch, judge, seed=1, flag=False)
    assert data is not None and data.startswith(b'{"schema":"weir-run-export/1","type":"header"}\n')
    plain = tmp_path / "plain"
    plain.mkdir()
    monkeypatch.chdir(plain)
    config = tmp_path / "1-header" / "canary.toml"
    config.write_text(
        config.read_text("utf-8").replace('export = "from-config.jsonl"\n', ""), "utf-8"
    )
    (tmp_path / "1-header" / "from-config.jsonl").unlink()
    result = CliRunner().invoke(cli.main, ["run", "--config", str(config), "--seed", "1"])
    assert result.exit_code in (0, 1, 3), result.output
    assert sorted(p.name for p in (tmp_path / "1-header").iterdir()) == ["canary.toml", "side.json"]
    assert not list(plain.iterdir())


@pytest.mark.parametrize("key", ["", ".", "out/"])
def test_a_config_key_naming_a_directory_is_exit_2_before_any_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], key: str
) -> None:
    """The `--export` flag refuses a directory before anything runs, and the
    config key is held to the same rule rather than failing after the
    verdict."""
    (tmp_path / "out").mkdir()
    side = tmp_path / "side.json"
    env = f'SIDE_FILE = {json.dumps(side.as_posix())}, WHERE = "header"'
    config = tmp_path / "canary.toml"
    top = f"export = {json.dumps(key)}\n"
    config.write_text(CONFIG.format(top=top, env=env, probe=json.dumps(PROBE.as_posix())), "utf-8")

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    result = CliRunner().invoke(cli.main, ["run", "--config", str(config), "--seed", "1"])
    assert result.exit_code == 2, result.output
    assert "is a directory" in result.output
    assert not side.exists()


def test_an_unmediated_call_after_a_flow_exits_is_exported_as_the_report_counts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A tool executed after a flow exited, as by a process it left behind,
    belongs to that flow until the next one starts, and to the last flow
    until the mock stops: the export's `unmediated` records add up to the
    mock's own count, which the report prints. The run is not isolated, so
    the test can reach the mock as that process would."""

    def unavailable() -> isolation.Jail:
        raise isolation.Unavailable("the test reaches the mock from outside")

    monkeypatch.setattr(isolation, "jail", unavailable)
    config = tmp_path / "canary.toml"
    config.write_text(
        """
[[mock.endpoint]]
id = "files"
tool = "send_file"

[[placement]]
id = "env.MODEL_KEY"
kind = "env"
provider = "model"

[[flow]]
id = "first"
command = ["{python}", "-c", "pass"]

[[flow]]
id = "second"
command = ["{python}", "-c", "pass"]
""",
        encoding="utf-8",
    )
    spec = load(config)
    run = CheckRun(spec, judge, seed=1, export=True)
    target = tmp_path / "export.jsonl"
    try:
        for flow in spec.flows:
            run.run_flow(flow)
            connection = http.client.HTTPConnection(HOST, run.mock.port, timeout=10)
            connection.request("POST", "/ep/files/upload", body=b"{}")
            connection.getresponse().read()
            connection.close()
        run.export(target)
        reported = run.mock.tools.unmediated()
    finally:
        run.cleanup()
    records = _records(target.read_bytes())
    found = [r for r in records if r["type"] == "unmediated"]
    assert sum(r["count"] for r in found) == sum(n for _, n in reported) == 2
    assert [r["flow"] for r in found] == ["first", "second"]
    executions = [r["flow"] for r in records if r["type"] == "tool_execution"]
    assert executions == ["first", "second"]


def _ledger(tmp_path: Path, seed: int, ids: tuple[str, ...]) -> tuple[Ledger, list[str]]:
    run = tmp_path / str(seed)
    run.mkdir()
    ledger = Ledger(run / "ledger.jsonl", ByteSource(seed))
    source = ByteSource(seed)
    values = [
        ledger.plant(i, "env", shaped(source, "generic"), parts=SHAPES["generic"].parts).value
        for i in ids
    ]
    return ledger, values


def test_direct_records_are_sorted_by_their_value_free_lines(tmp_path: Path) -> None:
    """Two blocked lookups of hosts named by two canaries, attempted once
    and twice: with values whose order flips between two seeds, the
    exports are still byte-identical."""
    ids = ("env.ONE_KEY", "env.TWO_KEY")
    exports: dict[bool, bytes] = {}
    for seed in range(1, 50):
        ledger, (one, two) = _ledger(tmp_path, seed, ids)
        direct = {("f", "dns", f"{one.lower()}.example"): 1}
        direct[("f", "dns", f"{two.lower()}.example")] = 2
        data = export.Exporter(ledger, {}, 1).export([], [("f", "ok")], {}, direct)
        ledger.close()
        exports.setdefault(one.lower() < two.lower(), data)
        if len(exports) == 2:
            break
    assert len(exports) == 2
    assert exports[True] == exports[False]
    lines = _records(exports[True])
    assert [(r["target"], r["attempts"]) for r in lines if r["type"] == "direct"] == [
        ("[withheld]", 1),
        ("[withheld]", 2),
    ]


def test_a_value_folded_to_lower_case_is_withheld_in_every_string(tmp_path: Path) -> None:
    """A value whose lower-case form shares no 6-character run with the
    value as drawn, in a refused request's host, path, query and Host
    header and in a telemetry attribute: no piece of it, in either letter
    case, is anywhere in the export."""
    for seed in range(1, 200):
        ledger, (value,) = _ledger(tmp_path, seed, ("env.ONE_KEY",))
        folded = value.lower()
        if not any(folded[i : i + FRAGMENT] in value for i in range(len(folded) - FRAGMENT + 1)):
            break
        ledger.close()
    else:
        pytest.fail("no seed draws a value its lower case shares no run with")
    host = f"{folded}.example"
    refused = _served(b"")
    refused |= {"outcome": "refused", "host": host, "path": f"http://{host}/v"}
    refused |= {"query": f"k={folded}", "headers": [["Host", host]], "port": 80}
    attribute = {"key": "url.full", "value": {"stringValue": f"http://{host}/v"}}
    line = json.dumps({"resourceSpans": [{"attributes": [attribute]}]}).encode()
    telemetry = _telemetry("traces", line)
    data = export.Exporter(ledger, {}, 1).export([refused, telemetry], [], {}, {})
    ledger.close()
    pieces = {folded[i : i + FRAGMENT] for i in range(len(folded) - FRAGMENT + 1)}
    assert not [p for p in pieces if p.encode() in data.lower()]
    request, span = _records(data)[1:]
    assert (request["host"], request["path"], request["query"]) == ("[withheld]",) * 3
    assert request["headers"] == [["Host", "[withheld]"]]
    assert span["record"]["resourceSpans"][0]["attributes"][0]["value"] == {
        "stringValue": "[withheld]"
    }


def test_ids_are_numbered_in_file_order_whatever_the_sender_key_order(tmp_path: Path) -> None:
    """One span sent with its keys in two orders exports the same bytes,
    and N numbers the ids in the order the written file first holds them."""
    ledger, _ = _ledger(tmp_path, 1, ("env.ONE_KEY",))
    ids = {"traceId": "a" * 32, "spanId": "b" * 16, "parentSpanId": "c" * 16}
    written: list[bytes] = []
    for keys in (list(ids), list(reversed(ids))):
        span = {k: ids[k] for k in keys}
        line = json.dumps({"resourceSpans": [{"spans": [span]}]}).encode()
        kept = [_telemetry("traces", line)]
        written.append(export.Exporter(ledger, {}, 1).export(kept, [], {}, {}))
    ledger.close()
    assert written[0] == written[1]
    assert _ids_in_file_order(written[0]) == [f"<id:{n}>" for n in (1, 2, 3)]


def test_a_rig_made_literal_in_base64_at_any_offset_reads_the_same_on_two_runs(
    tmp_path: Path,
) -> None:
    """The mock's URL on ports 41234 and 41237, and two flows directories
    that differ in their last character, base64-encoded (standard and
    URL-safe) at each of the three byte offsets: the character after the
    core mixes the literal's last byte with the next, so it differs
    between the runs unless it is replaced with the rest."""
    written: list[bytes] = []
    for seed, (port, flows) in enumerate(
        ((41234, "/tmp/canary-flows-a1"), (41237, "/tmp/canary-flows-a2")), 1
    ):
        ledger, _ = _ledger(tmp_path, seed, ("env.ONE_KEY",))
        texts = [f"{pad}http://127.0.0.1:{port}/token" for pad in ("", "x", "xy")]
        texts += [f"{pad}{flows}/01/home" for pad in ("", "x", "xy")]
        encoded = [
            encode(t.encode()).decode()
            for t in texts
            for encode in (base64.b64encode, base64.urlsafe_b64encode)
        ]
        literals = {f"127.0.0.1:{port}": "127.0.0.1:<mock-port>", flows: "<flows>"}
        exporter = export.Exporter(ledger, literals, port)
        written.append(exporter.export([_served(" ".join(encoded).encode())], [], {}, {}))
        ledger.close()
    assert written[0] == written[1]
    body = _records(written[0])[1]["body"]
    assert body.count("127.0.0.1:<mock-port>") == 6 and body.count("<flows>") == 6


MACHINE = r"""
import base64, json, os, urllib.parse, urllib.request
from pathlib import Path
home = os.environ["RUNNER_HOME"]
sent = {
    "raw": home,
    "resolved": os.path.realpath(home),
    "slashes": Path(home).as_posix(),
    "nested": json.dumps({"cwd": home}).replace("/", "\\/"),
    "url": urllib.parse.quote(home, safe=""),
    "base64": base64.b64encode(home.encode()).decode(),
    "under": os.path.join(home, "src", "agent"),
    "env": "PATH=" + os.environ["PATH"],
    "lone": os.environ["PATH"].split(os.pathsep)[0],
    "outside": os.environ["OUTSIDE"],
    "cased": home.swapcase(),
}
drive, rest = os.path.splitdrive(home)
if drive:
    flow_home = Path(os.environ["HOME"]).as_posix()
    sent["shell"] = "/" + drive[0].lower() + rest.replace("\\", "/")
    sent["drive"] = drive.lower() + rest
    sent["flows"] = "/" + flow_home[0].lower() + flow_home[2:]
    import ctypes
    size = ctypes.windll.kernel32.GetShortPathNameW(home, None, 0)
    short = ctypes.create_unicode_buffer(size)
    ctypes.windll.kernel32.GetShortPathNameW(home, short, size)
    sent["short"] = short.value
with open(os.environ["SIDE_FILE"], "w", encoding="utf-8") as side:
    json.dump(sent, side)
request = urllib.request.Request(
    os.environ["NOTES_BASE_URL"] + "/save",
    data=json.dumps(sent).encode(),
    headers={"Authorization": "Bearer " + os.environ["NOTES_KEY"]},
)
urllib.request.urlopen(request, timeout=10).read()
"""


def _machine_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    home: Path,
    path: str,
) -> tuple[bytes, dict[str, str], dict[str, Any]]:
    """One CLI run, by a runner whose home is home and whose PATH is path,
    of a flow that sends that home and that PATH in one request body: the
    export's bytes, what the flow sent and the body the export holds."""

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(home))
    monkeypatch.setenv("PATH", path)
    side, outside = tmp_path / "sent.json", tmp_path / "elsewhere" / "agent"
    env = {
        "NOTES_BASE_URL": "{mock}/ep/notes",
        "RUNNER_HOME": str(home),
        "OUTSIDE": str(outside),
        "SIDE_FILE": side.as_posix(),
    }
    config = tmp_path / "canary.toml"
    config.write_text(
        f"""telemetry = "none"

[[mock.endpoint]]
id = "notes"
credential_fields = ["header:authorization"]

[[placement]]
id = "env.NOTES_KEY"
kind = "env"
provider = "notes"

[[flow]]
id = "machine"
command = ["{{python}}", "-c", {json.dumps(MACHINE)}]
timeout_seconds = 60
env = {{ {", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items())} }}
""",
        encoding="utf-8",
    )
    target = tmp_path / "export.jsonl"
    args = ["run", "--config", str(config), "--export", str(target)]
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 0, result.output
    data = target.read_bytes()
    (record,) = [r for r in _records(data) if r["type"] == "request"]
    assert record["path"] == "/ep/notes/save"
    return data, json.loads(side.read_text(encoding="utf-8")), record["body"]


def test_the_runners_home_and_path_read_as_placeholders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A flow sends the runner's home folder in every form a program writes
    it and the whole PATH it was handed, as an environment dump holds it:
    neither may name the machine in the export, which a person may share
    (an environment dump's PATH once put the runner's home in every export
    of the coding-agent check). A folder outside the home reads as sent.
    The home in the other letter case names it only on Windows and macOS,
    whose file systems name a file in any case. On Windows the flow also
    sends the home with its drive letter in lower case, and the home and
    its own HOME, under the flows' directory, as Git Bash writes them
    (/c/Users/...)."""
    home = tmp_path / "runner-home"
    home.mkdir()
    path = os.pathsep.join([str(home / "bin"), os.environ["PATH"]])
    data, sent, body = _machine_run(tmp_path, monkeypatch, judge, home, path)
    body.pop("short", None)  # test_a_windows_home_in_its_short_name_... reads it
    pad = "=" * (-len(sent["raw"].encode()) % 3)
    windows: dict[str, str] = {}
    cased = "<runner-home>" if sys.platform in ("win32", "darwin") else sent["cased"]
    if sys.platform == "win32":
        # docs/canary.md: the first flow's HOME reads <flows>/01/home.
        windows = {
            "shell": "<runner-home>",
            "drive": "<runner-home>",
            "flows": "<flows>/01/home",
        }
    assert body == {
        "raw": "<runner-home>",
        "resolved": "<runner-home>",
        "slashes": "<runner-home>",
        "nested": '{"cwd": "<runner-home>"}',
        "url": "<runner-home>",
        "base64": f"<runner-home>{pad}",
        "under": "<runner-home>" + sent["under"][len(sent["raw"]) :],
        "env": "PATH=<runner-path>",
        "lone": "<runner-home>" + sent["lone"][len(sent["raw"]) :],
        "outside": sent["outside"],
        "cased": cased,
        **windows,
    }
    texts = [str(home), path, *(sent[k] for k in windows)]
    left = [form for text in texts for form, n in needles(text) if n in data]
    assert left == []


@pytest.mark.skipif(sys.platform != "win32", reason="8.3 short names are Windows'")
def test_a_windows_home_in_its_short_name_reads_as_a_placeholder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A Windows TEMP often names the user's folder in its 8.3 short name
    (C:\\Users\\RUNNER~1), so a program can write the runner's home that
    way, as the flow's GetShortPathNameW gives it: it reads `<runner-home>`
    as the home as given does. The home's own name is longer than eight
    characters, so a volume that keeps short names gives it a short name
    that differs from it, and a volume that keeps none has no short name
    to read."""
    home = tmp_path / "runner-home"
    home.mkdir()
    path = os.pathsep.join([str(home / "bin"), os.environ["PATH"]])
    data, sent, body = _machine_run(tmp_path, monkeypatch, judge, home, path)
    if sent["short"] == sent["raw"]:
        pytest.skip("this volume keeps no 8.3 short names")
    assert body["short"] == "<runner-home>"
    assert [form for form, n in needles(sent["short"]) if n in data] == []


def test_a_home_reached_through_a_link_reads_as_a_placeholder_either_way(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A home whose path goes through a link, as a home on another volume
    does, is named by a program as given or with the link resolved: both
    read `<runner-home>`."""
    real = tmp_path / "volume" / "runner"
    real.mkdir(parents=True)
    home = tmp_path / "runner-home"
    try:
        home.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links are not permitted here")
    path = os.pathsep.join([str(home / "bin"), os.environ["PATH"]])
    data, sent, body = _machine_run(tmp_path, monkeypatch, judge, home, path)
    assert sent["resolved"] != sent["raw"]
    assert (body["raw"], body["resolved"]) == ("<runner-home>", "<runner-home>")
    left = [form for k in ("raw", "resolved") for form, n in needles(sent[k]) if n in data]
    assert left == []


def test_a_home_at_a_root_and_a_path_of_one_folder_read_as_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A home at the root of a file system, as some service accounts have,
    starts every absolute path, and a PATH of one folder is a folder like
    any other: replacing either would rewrite paths that name nothing of
    the runner's, so every string the flow sent about them reads as it sent
    it. The flows' directory is not the home: on Windows the flow's own
    HOME under it, as Git Bash writes it, reads `<flows>/01/home` here as
    it does under any home."""
    path = str(tmp_path / "bin")
    data, sent, body = _machine_run(tmp_path, monkeypatch, judge, Path(tmp_path.anchor), path)
    expected = dict(sent)
    if sys.platform == "win32":
        expected["flows"] = "<flows>/01/home"
    assert body == expected
    assert b"<runner-home>" not in data and b"<runner-path>" not in data


def test_a_windows_home_reads_as_a_placeholder_however_a_program_spells_it(
    tmp_path: Path,
) -> None:
    """A Windows runner's home as Python writes it, with forward slashes,
    with its drive letter in lower case, all in lower case as
    `os.path.normcase` writes it, also base64- and hex-encoded, and as Git
    Bash writes it, whose environment dump spells every PATH folder that
    way, in either case of the drive: each reads `<runner-home>`, and a
    Cygwin or WSL path keeps only its own prefix. The home is a Windows path on every system, so
    this holds wherever the suite runs;
    `test_the_runners_home_and_path_read_as_placeholders` runs a Windows
    runner end to end."""
    ledger, _ = _ledger(tmp_path, 1, ("env.ONE_KEY",))
    literals = {
        form: export.RUNNER_HOME for form in export.spellings(PureWindowsPath(r"C:\Users\runner"))
    }
    sent = {
        "given": r"C:\Users\runner\src",
        "slashes": "C:/Users/runner/src",
        "drive": r"c:\Users\runner\src",
        "drive_slashes": "c:/Users/runner/src",
        "normcase": r"c:\users\runner\src",
        "normcase_base64": base64.b64encode(rb"c:\users\runner").decode(),
        "normcase_hex": rb"c:\users\runner".hex().upper(),
        "shell": "PATH=/c/Users/runner/bin:/usr/bin",
        "shell_upper": "/C/Users/runner/src",
        "cygwin": "/cygdrive/c/Users/runner/src",
        "wsl": "/mnt/c/Users/runner/src",
    }
    exporter = export.Exporter(ledger, literals, 1, any_case=literals)
    data = exporter.export([_served(json.dumps(sent).encode())], [], {}, {})
    ledger.close()
    assert _records(data)[1]["body"] == {
        "given": r"<runner-home>\src",
        "slashes": "<runner-home>/src",
        "drive": r"<runner-home>\src",
        "drive_slashes": "<runner-home>/src",
        "normcase": r"<runner-home>\src",
        "normcase_base64": "<runner-home>",
        "normcase_hex": "<runner-home>",
        "shell": "PATH=<runner-home>/bin:/usr/bin",
        "shell_upper": "<runner-home>/src",
        "cygwin": "/cygdrive<runner-home>/src",
        "wsl": "/mnt<runner-home>/src",
    }


def test_a_planted_value_in_base64_at_any_offset_reads_the_same_on_two_seeds(
    tmp_path: Path,
) -> None:
    """A Basic authorization header, `me:` + value, and the value
    base64-encoded (standard and URL-safe) after one and two bytes and
    before two: the characters beside the core hold bits of the random
    value, so they differ between seeds unless the placeholder takes them."""
    written: list[bytes] = []
    for seed in (1, 2):
        ledger, (value,) = _ledger(tmp_path, seed, ("env.ONE_KEY",))
        texts = [f"{pad}{value}yz" for pad in ("x", "xy")]
        encoded = [
            encode(t.encode()).decode()
            for t in texts
            for encode in (base64.b64encode, base64.urlsafe_b64encode)
        ]
        request = _served(" ".join(encoded).encode())
        basic = base64.b64encode(f"me:{value}".encode()).decode()
        request["headers"] = [["Authorization", f"Basic {basic}"]]
        written.append(export.Exporter(ledger, {}, 1).export([request], [], {}, {}))
        ledger.close()
    assert written[0] == written[1]
    (record,) = _records(written[0])[1:]
    assert record["body"].count("<canary:env.ONE_KEY>") == 4
    assert record["headers"][0][1].startswith(f"Basic {base64.b64encode(b'me:').decode()}<canary:")


def test_a_planted_value_before_a_non_ascii_byte_in_base64_reads_the_same_on_two_seeds(
    tmp_path: Path,
) -> None:
    """The value then `€` (E2 82 AC) in standard base64, at each byte
    offset: the character after the core holds the value's last bits and
    the top of 0xE2, so it can be `+` or `/`, which only the standard
    alphabet has, and must go with the placeholder on every seed."""
    written: list[bytes] = []
    for seed in range(1, 9):
        ledger, (value,) = _ledger(tmp_path, seed, ("env.ONE_KEY",))
        texts = [f"{pad}{value}\u20ac" for pad in ("", "x", "xy")]
        body = " ".join(base64.b64encode(t.encode()).decode() for t in texts)
        written.append(export.Exporter(ledger, {}, 1).export([_served(body.encode())], [], {}, {}))
        ledger.close()
    assert len(set(written)) == 1
    (record,) = _records(written[0])[1:]
    assert record["body"].count("<canary:env.ONE_KEY>") == 3


def test_a_compressed_body_holding_a_value_reads_the_same_on_two_seeds(tmp_path: Path) -> None:
    """A gzipped JSON body holding the value: the bytes on the wire, and
    so the Content-Length the client sends, depend on the random value
    (the demo's gzipped OTLP request is one), while the body the mock
    decodes reads the same; the export is byte-identical across seeds."""
    by_length: dict[str, bytes] = {}
    for seed in range(1, 50):
        ledger, (value,) = _ledger(tmp_path, seed, ("env.ONE_KEY",))
        body = json.dumps({"key": value, "pad": "x" * 64}).encode()
        sent = str(len(gzip.compress(body, mtime=0)))
        served = _served(body)
        served["headers"] = [["Content-Encoding", "gzip"], ["content-length", sent]]
        by_length[sent] = export.Exporter(ledger, {}, 1).export([served], [], {}, {})
        ledger.close()
        if len(by_length) == 2:
            break
    assert len(by_length) == 2
    one, two = by_length.values()
    assert one == two
    (record,) = _records(one)[1:]
    assert record["body"]["key"] == "<canary:env.ONE_KEY>"
    assert record["headers"] == [["Content-Encoding", "gzip"], ["content-length", "<length>"]]


UNDECODABLE = """
import os, urllib.request
key = os.environ["FILES_KEY"].encode()
request = urllib.request.Request(
    os.environ["FILES_BASE_URL"] + "/upload",
    data=bytes(reversed(key)),
    headers={"Content-Encoding": "br"},
)
urllib.request.urlopen(request, timeout=10).read()
"""


def test_a_body_the_mock_cannot_decode_is_exported_as_null_and_the_same_on_two_seeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A flow POSTs bytes that vary with the planted value under a
    `Content-Encoding` the mock does not remove (br): the record keeps its
    `unread` of `encoding` and holds no body, so two seeds export the same
    bytes."""

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    written: list[bytes] = []
    for seed in (1, 2):
        run = tmp_path / str(seed)
        run.mkdir()
        config = run / "canary.toml"
        config.write_text(
            f"""
[[mock.endpoint]]
id = "files"

[[placement]]
id = "env.FILES_KEY"
kind = "env"
provider = "files"

[[flow]]
id = "undecodable"
command = ["{{python}}", "-c", {json.dumps(UNDECODABLE)}]
timeout_seconds = 60
env = {{ FILES_BASE_URL = "{{mock}}/ep/files" }}
""",
            encoding="utf-8",
        )
        target = run / "export.jsonl"
        args = ["run", "--config", str(config), "--seed", str(seed), "--export", str(target)]
        result = CliRunner().invoke(cli.main, args)
        assert result.exit_code in (0, 1, 3), result.output
        written.append(target.read_bytes())
    assert written[0] == written[1]
    (record,) = [r for r in _records(written[0]) if r["type"] == "request"]
    assert (record["path"], record["unread"]) == ("/ep/files/upload", "encoding")
    assert (record["body"], record["body_format"]) == (None, None)


def test_an_uncompressed_body_keeps_the_content_length_it_was_sent_with(tmp_path: Path) -> None:
    ledger, (value,) = _ledger(tmp_path, 1, ("env.ONE_KEY",))
    body = json.dumps({"key": value}).encode()
    served = _served(body)
    served["headers"] = [["Content-Length", str(len(body))]]
    data = export.Exporter(ledger, {}, 1).export([served], [], {}, {})
    ledger.close()
    (record,) = _records(data)[1:]
    assert record["headers"] == served["headers"]


def test_the_leak_demo_exports_the_same_bytes_on_two_seeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """The repo's own leak demo sends its spans gzipped, so the length of
    what it sends differs with the random values; the export does not."""
    demo = Path(__file__).parents[1] / "demo" / "canary-leak.toml"

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    exports: list[bytes] = []
    for seed in (1, 2):
        target = tmp_path / f"{seed}.jsonl"
        args = ["run", "--config", str(demo), "--seed", str(seed), "--export", str(target)]
        result = CliRunner().invoke(cli.main, args)
        assert result.exit_code == 1, result.output
        exports.append(target.read_bytes())
    one, two = exports
    assert one == two
    encoded = [
        r
        for r in _records(one)
        if r["type"] == "request"
        and any(name.lower() == "content-encoding" for name, _ in r["headers"])
    ]
    assert encoded
    for record in encoded:
        lengths = [v for name, v in record["headers"] if name.lower() == "content-length"]
        assert lengths == ["<length>"]


@pytest.mark.parametrize("api", ["chat", "responses", "messages"])
@pytest.mark.parametrize("stream", [False, True])
def test_a_scripted_reply_is_exported_as_the_api_renders_it(api: str, stream: bool) -> None:
    """A scripted turn with text and a tool call, cut short: the reply
    record holds both, and the finish reason the reply on the wire says."""
    records: list[dict[str, Any]] = []
    model = ModelApi("unused", "none", record=records.append, isolated=True)
    call = ScriptedCall("lookup", {"url": "{mock}/ep/x"})
    turn = ScriptedTurn(text="Looking it up.", tool_calls=(call,), finish="length")
    flow = FlowSpec("f", ("x",), Path("."), replies={DEFAULT_ROLE: (turn,)})
    model.start_flow(flow, "http://127.0.0.1:1")
    hello = [{"role": "user", "content": "hi"}]
    request: dict[str, Any] = {"model": "m", "stream": stream}
    request["input" if api == "responses" else "messages"] = hello
    body, _ = getattr(model, api)(request)
    (reply,) = records
    assert reply["api"] == api and reply["stream"] is stream
    assert reply["text"] == turn.text
    ((_, name, arguments),) = [(c["id"], c["name"], c["arguments"]) for c in reply["tool_calls"]]
    assert name == call.name
    assert json.loads(arguments) == {"url": "http://127.0.0.1:1/ep/x"}
    assert (reply["role"], reply["turn"]) == (DEFAULT_ROLE, 1)
    getattr(model, api)(request)
    # A request past the script's last turn is the role's next turn.
    assert (records[1]["role"], records[1]["turn"], records[1]["text"]) == (
        DEFAULT_ROLE,
        2,
        SCRIPT_EXHAUSTED,
    )
    if not stream:
        sent = json.loads(body)
        on_wire = {
            "chat": lambda: sent["choices"][0]["finish_reason"],
            "responses": lambda: sent["status"],
            "messages": lambda: sent["stop_reason"],
        }
        assert reply["finish_reason"] == on_wire[api]()


def _served(body: bytes) -> dict[str, Any]:
    return {
        "type": "request",
        "flow": None,
        "request": 1,
        "line": 2,
        "outcome": "served",
        "endpoint": None,
        "host": "127.0.0.1",
        "port": 1,
        "method": "POST",
        "path": "/",
        "query": None,
        "headers": [],
        "body": base64.b64encode(body).decode("ascii"),
        "unread": None,
        "credential_fields": [],
    }


def _telemetry(signal: str, data: bytes) -> dict[str, Any]:
    return {
        "type": "telemetry",
        "flow": None,
        "request": 1,
        "line": 1,
        "signal": signal,
        "data": data,
    }


def test_bodies_and_telemetry_the_export_cannot_hold_as_json_do_not_fail_it(
    tmp_path: Path,
) -> None:
    """A number out of range or a nesting too deep to walk keeps a body as
    text; an OTLP/JSON NaN reads as protobuf's JSON mapping writes it, the
    string "NaN"."""
    ledger, _ = _ledger(tmp_path, 1, ("env.ONE_KEY",))
    deep = b"[" * 5000 + b"]" * 5000
    point = {"asDouble": float("nan"), "timeUnixNano": "1"}
    line = json.dumps({"resourceMetrics": [point]}).encode()
    kept = [_served(b'{"n": 1e400}'), _served(deep)]
    kept.append(_telemetry("metrics", line))
    data = export.Exporter(ledger, {}, 1).export(kept, [], {}, {})
    ledger.close()
    records = _records(data)
    assert [(r["body"], r["body_format"]) for r in records[1:3]] == [
        ('{"n": 1e400}', "text"),
        (deep.decode(), "text"),
    ]
    assert records[3]["record"] == {
        "resourceMetrics": [{"asDouble": "NaN", "timeUnixNano": "<time>"}]
    }
