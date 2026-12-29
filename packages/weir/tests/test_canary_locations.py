"""A hit's location names one place (docs/canary.md, "Locations").

A key that held `.`, `[` or `]` printed like a path: a body member named
`a.b` read as `b` inside `a`, and one named `messages[1]` as the second
message, so two places could print one location. Each test plants fake
values at places whose keys the old printing ran together, runs the
judge's command line and reads every location back with the contract's
reading (`fx.steps`, stdlib json for a quoted key), never the judge's
printer.
"""

from __future__ import annotations

import json
import typing
from pathlib import Path
from urllib.parse import quote

import canary_fixtures as fx

type Steps = list[str | int]

# A key holding each kind of character the contract quotes a key for.
EDGE_KEYS = [
    "a.b",
    "messages[1]",
    "x]",
    'q"t',
    "b\\s",
    "[withheld]",
    "",
    "line\nbreak",
    "del\x7f",
    "zero​width",
    "tag\U000e0001",
]
# Keys the contract does not quote: printable, none of those characters,
# 1 to 200 characters.
PLAIN_KEYS = ["naïve", "0", " space", "k" * 200]


def _values(pids: typing.Iterable[str]) -> dict[str, str]:
    return {pid: fx.fake_value(f"locations:{pid}") for pid in pids}


def _ledger(tmp_path: Path, values: dict[str, str]) -> Path:
    return fx.write_ledger(
        tmp_path / "ledger.jsonl", [fx.placement(pid, v) for pid, v in values.items()]
    )


def _clean_otlp(tmp_path: Path) -> Path:
    path = tmp_path / "clean.jsonl"
    fx.write(path, fx.traces(fx.span("clean")) + "\n")
    return path


def _judge_requests(tmp_path: Path, values: dict[str, str], *records: dict[str, object]) -> fx.Run:
    requests = fx.write_requests(tmp_path / "requests.jsonl", records)
    return fx.judge(
        _ledger(tmp_path, values), [_clean_otlp(tmp_path)], requests=[requests], as_json=True
    )


def _judge_body(tmp_path: Path, values: dict[str, str], body: object) -> fx.Run:
    return _judge_requests(tmp_path, values, fx.request(body=json.dumps(body).encode()))


def _hits(run: fx.Run) -> list[dict[str, typing.Any]]:
    return typing.cast(list[dict[str, typing.Any]], run.report["hits"])


def _read(run: fx.Run) -> dict[str, Steps]:
    return {h["placement"]: fx.steps(h["location"]) for h in _hits(run)}


def test_every_body_location_reads_back_as_the_one_member_its_value_is_in(
    tmp_path: Path,
) -> None:
    keys = EDGE_KEYS + PLAIN_KEYS
    v = _values([*(f"p.key{i}" for i in range(len(keys))), "p.nested", "p.second", "p.deep"])
    body: dict[str, object] = {key: v[f"p.key{i}"] for i, key in enumerate(keys)}
    # The places the old printing gave the location of `a.b`, `messages[1]`
    # and `list[0].k.k`.
    body |= {
        "a": {"b": v["p.nested"]},
        "messages": ["clean", v["p.second"]],
        "list": [{"k.k": v["p.deep"]}],
    }

    run = _judge_body(tmp_path, v, body)

    fx.assert_value_free(run.stdout + run.stderr, v.values())
    expected: dict[str, Steps] = {f"p.key{i}": ["body", key] for i, key in enumerate(keys)}
    expected |= {
        "p.nested": ["body", "a", "b"],
        "p.second": ["body", "messages", 1],
        "p.deep": ["body", "list", 0, "k.k"],
    }
    assert _read(run) == expected
    assert len({h["location"] for h in _hits(run)}) == len(expected)
    # Each key is written as the contract writes it, so one that is not
    # printable never reaches the report as it is; a key the contract does
    # not quote prints as `.key`, as it always did.
    printed = {h["placement"]: h["location"] for h in _hits(run)}
    assert [printed[f"p.key{i}"] for i in range(len(keys))] == [
        "body" + fx.member(key) for key in keys
    ]
    assert printed["p.nested"] == "body.a.b"
    assert printed["p.second"] == "body.messages[1]"
    for i, key in enumerate(PLAIN_KEYS, start=len(EDGE_KEYS)):
        assert printed[f"p.key{i}"] == f"body.{key}"


def test_every_telemetry_location_reads_back_as_the_one_key_its_value_is_in(
    tmp_path: Path,
) -> None:
    v = _values(
        [
            "p.dotted",
            "p.kvlist",
            "p.bracket",
            "p.array",
            "p.edges",
            "p.event",
            "p.resource",
            "p.log",
            "p.log_body",
            "p.metadata",
            "p.point",
        ]
    )

    def kvlist(key: str, *entries: dict[str, object]) -> dict[str, object]:
        return {"key": key, "value": {"kvlistValue": {"values": list(entries)}}}

    def array(key: str, *items: str) -> dict[str, object]:
        values = [{"stringValue": item} for item in items]
        return {"key": key, "value": {"arrayValue": {"values": values}}}

    span = fx.span(
        "op",
        attributes=[
            fx.kv("app.config", v["p.dotted"]),
            kvlist("app", fx.kv("config", v["p.kvlist"])),
            fx.kv("headers[0]", v["p.bracket"]),
            array("headers", v["p.array"]),
            kvlist('q"t]', fx.kv("b\\s", v["p.edges"])),
        ],
        events=[{"name": "e", "attributes": [fx.kv("http.request.header.x", v["p.event"])]}],
    )
    log: dict[str, object] = {
        "attributes": [fx.kv("log.key", v["p.log"])],
        "body": {"kvlistValue": {"values": [fx.kv("a.b", v["p.log_body"])]}},
    }
    point = {"asDouble": 1.0, "attributes": [fx.kv("dp.key", v["p.point"])]}
    metric: dict[str, object] = {
        "name": "m",
        "metadata": [fx.kv("meta.key", v["p.metadata"])],
        "gauge": {"dataPoints": [point]},
    }
    otlp = tmp_path / "otlp.jsonl"
    lines = [
        fx.traces(span, resource=[fx.kv("service.name", v["p.resource"])]),
        fx.logs(log),
        fx.metrics(metric),
    ]
    fx.write(otlp, "".join(line + "\n" for line in lines))

    run = fx.judge(_ledger(tmp_path, v), [otlp], as_json=True)

    fx.assert_value_free(run.stdout + run.stderr, v.values())
    read = {h["placement"]: (h["signal"], fx.steps(h["location"])) for h in _hits(run)}
    assert read == {
        "p.dotted": ("traces", ["attributes", "app.config"]),
        "p.kvlist": ("traces", ["attributes", "app", "config"]),
        "p.bracket": ("traces", ["attributes", "headers[0]"]),
        "p.array": ("traces", ["attributes", "headers", 0]),
        "p.edges": ("traces", ["attributes", 'q"t]', "b\\s"]),
        "p.event": ("traces", ["events", 0, "attributes", "http.request.header.x"]),
        "p.resource": ("traces", ["resource", "attributes", "service.name"]),
        "p.log": ("logs", ["attributes", "log.key"]),
        "p.log_body": ("logs", ["body", "a.b"]),
        "p.metadata": ("metrics", ["metadata", "meta.key"]),
        "p.point": ("metrics", ["dataPoints", 0, "attributes", "dp.key"]),
    }
    assert len({h["location"] for h in _hits(run)}) == len(v)


def test_a_parameter_header_or_field_name_holding_an_edge_is_quoted(tmp_path: Path) -> None:
    v = _values(["p.query", "p.header", "p.form"])
    form = [("Content-Type", "application/x-www-form-urlencoded")]

    run = _judge_requests(
        tmp_path,
        v,
        fx.request(query=f"{quote('user[id]')}={v['p.query']}"),
        fx.request(headers=[("X.Trace", v["p.header"])]),
        fx.request(headers=form, body=f"{quote('a.b')}={v['p.form']}".encode()),
    )

    fx.assert_value_free(run.stdout + run.stderr, v.values())
    # docs/canary.md, "Attribution": a parameter or field name is printed
    # percent-decoded, a header name in lower case.
    assert _read(run) == {
        "p.query": ["query", "user[id]"],
        "p.header": ["headers", "x.trace"],
        "p.form": ["body", "a.b"],
    }


def test_a_withheld_key_is_not_the_key_named_withheld(tmp_path: Path) -> None:
    v = _values(["p.literal", "p.named"])
    # A key holding a run of 6 of a value's characters is withheld.
    body = {"[withheld]": v["p.literal"], f"k{v['p.named'][:6]}": v["p.named"]}

    run = _judge_body(tmp_path, v, body)

    fx.assert_value_free(run.stdout + run.stderr, v.values())
    assert _read(run) == {
        "p.literal": ["body", "[withheld]"],
        "p.named": ["body", fx.WITHHELD_STEP],
    }


def test_a_key_whose_quoted_form_would_show_a_run_of_a_value_is_withheld(
    tmp_path: Path,
) -> None:
    # The key, a line break and three letters, holds no run of 6 of the
    # value; quoted it reads `"\nbcd"`, whose first 6 characters are the
    # value's.
    value = '"\\nbcd' + fx.fake_value("quoted-run", 18)

    run = _judge_body(tmp_path, {"p.v": value}, {"\nbcd": {"k": value}})

    fx.assert_value_free(run.stdout + run.stderr, [value])
    assert [fx.steps(h["location"]) for h in _hits(run)] == [["body", fx.WITHHELD_STEP, "k"]]


def test_a_long_key_is_cut_inside_its_quotes_and_never_inside_an_escape(tmp_path: Path) -> None:
    # 150 letters and then line breaks, two characters each once quoted, so
    # the cut falls inside the run of escapes; and a key of plain letters
    # that is too long to print whole.
    keys = {"p.escaped": "k" * 150 + "\n" * 30, "p.plain": "p" * 201}
    v = _values(keys)

    run = _judge_body(tmp_path, v, {keys[pid]: v[pid] for pid in keys})

    fx.assert_value_free(run.stdout + run.stderr, v.values())
    assert sorted(h["placement"] for h in _hits(run)) == sorted(keys)
    for hit in _hits(run):
        key = keys[hit["placement"]]
        location: str = hit["location"]
        assert location.startswith('body["') and location.endswith('..."]')
        content = location.removeprefix('body["').removesuffix('..."]')
        # stdlib json reads what is kept, so no escape was cut.
        kept: str = json.loads(f'"{content}"')
        assert key.startswith(kept)
        # It keeps as many characters as fit in 197, and no more.
        next_char = json.dumps(key[len(kept)])[1:-1]
        assert len(content) <= 197 < len(content) + len(next_char)
        assert fx.steps(location) == ["body", kept + "..."]
