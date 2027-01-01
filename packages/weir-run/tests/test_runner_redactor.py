"""`weir-run guard --redactor`: a transcript redactor over seeded transcripts.

Every state is derived from a real run (real mock, judge and jail) of a
redactor of this folder's or of Weir's stand-in. What the stand-in does to a
JSON line is worked out in `data/redactor_demo/expected.json` and locked
before the tests ran; the other redactors' outcomes follow from what they do
(`_redactors.py`).
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import importlib.metadata
import io
import json
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, cast

import msgspec
import pytest
from _need_jail import need_jail
from click.testing import CliRunner

from weir_run import (
    cli,
    config,
    flows,
    isolation,
    ledger,
    redactor,
    redactor_report,
    shapes,
    spec,
    transcript,
    workfolder,
)
from weir_run import judge as judge_cli
from weir_run.redactors import DEMO

DATA = Path(__file__).parent / "data" / "redactor_demo" / "expected.json"
PROGRAM = Path(__file__).parent / "_redactors.py"
SCHEMAS = Path(__file__).parents[1] / "schema_artifacts"
EXPECTED = json.loads(DATA.read_text("utf-8"))
# The digest the expectations were locked at, before any test ran.
LOCKED = "9c20f4be2b69c3287b780f5284642041650d150e30f2c8a021006d1331de1cdd"
ALL = redactor.seeds()
# One place, one kind of value per form: seven transcripts, for the tests that
# are about how a redactor is run rather than what it redacts.
SMALL = [s for s in ALL if s.place == "env-dump" and s.value == "openai"]


def _command(*words: str) -> str:
    return f"{{python}} {shlex.quote(str(PROGRAM))} {' '.join(words)}"


class Full:
    def __init__(self, code: int, output: str, report: dict[str, Any], kept: list[str]) -> None:
        self.code = code
        self.output = output
        self.report = report
        self.planted = kept
        self.seeds: dict[str, dict[str, Any]] = {
            s["id"]: s for s in report["redactors"][0]["seeds"]
        }


def _invoke(tmp_path: Path, *args: str) -> Full:
    """One real `weir-run guard` run over every seed, through the CLI."""
    planted: list[str] = []
    real = ledger.Ledger.plant
    mp = pytest.MonkeyPatch()

    def spy(self: ledger.Ledger, *a: Any, **k: Any) -> Any:
        placement = real(self, *a, **k)
        planted.append(placement.value)
        return placement

    mp.setattr(ledger.Ledger, "plant", spy)
    try:
        path = tmp_path / "report.json"
        result = CliRunner().invoke(cli.main, ["guard", *args, "--redactor-report", str(path)])
    finally:
        mp.undo()
    report: dict[str, Any] = json.loads(path.read_text("utf-8")) if path.exists() else {}
    return Full(result.exit_code, result.output, report, planted)


@pytest.fixture(scope="module")
def stand_in(tmp_path_factory: pytest.TempPathFactory) -> Full:
    need_jail().close()
    return _invoke(tmp_path_factory.mktemp("stand-in"), "--redactor", str(DEMO[0]))


@pytest.fixture(scope="module")
def no_op(tmp_path_factory: pytest.TempPathFactory) -> Full:
    need_jail().close()
    return _invoke(tmp_path_factory.mktemp("no-op"), "--redactor", _command("cat"))


@pytest.fixture(scope="module")
def deleted(tmp_path_factory: pytest.TempPathFactory) -> Full:
    need_jail().close()
    return _invoke(tmp_path_factory.mktemp("deleted"), "--redactor", _command("nothing"))


@pytest.fixture(scope="module")
def complete(tmp_path_factory: pytest.TempPathFactory) -> Full:
    need_jail().close()
    return _invoke(tmp_path_factory.mktemp("complete"), "--redactor", _command("head-dir {dir}"))


def _small(command: str) -> tuple[redactor.Result, str]:
    """One real run of `command` over the seven SMALL seeds."""
    need_jail().close()
    err = io.StringIO()
    done = redactor.run_one(
        redactor.from_command(command), SMALL, judge_cli.resolve(), err=err, seed=None
    )
    return done, err.getvalue()


def _states(done: redactor.Result) -> set[str]:
    return {r.state for r in done.rows}


# --- the locked expectations ----------------------------------------------------


def test_the_expectations_are_the_ones_locked_before_any_run() -> None:
    assert hashlib.sha256(DATA.read_bytes()).hexdigest() == LOCKED


def test_the_seeds_are_every_form_at_every_place_with_every_kind_of_value() -> None:
    dims = [(s.form, s.place, s.value) for s in ALL]
    assert len(dims) == len(set(dims))
    assert {s.form for s in ALL} == set(EXPECTED["forms"])
    assert {s.place for s in ALL} == set(EXPECTED["places"])
    assert {s.value for s in ALL} == set(EXPECTED["values"])
    assert len(ALL) == len(EXPECTED["forms"]) * len(EXPECTED["places"]) * len(EXPECTED["values"])
    assert len({s.file for s in ALL}) == len(ALL)


# --- the stand-in -------------------------------------------------------------------


def _expected_stand_in(form: str, value: str) -> str:
    rule = EXPECTED["prefix-redactor"]
    gone = form in rule["redacts_forms"] and value in rule["redacts_values"]
    return "redacted" if gone else "survived"


def test_the_stand_in_redacts_what_its_prefixes_catch_in_the_forms_json_undoes(
    stand_in: Full,
) -> None:
    assert stand_in.code == 1
    assert set(stand_in.seeds) == {s.id for s in ALL}
    for s in ALL:
        row = stand_in.seeds[s.id]
        assert (row["form"], row["place"], row["value"]) == (s.form, s.place, s.value)
        assert row["state"] == _expected_stand_in(s.form, s.value), s.id


def test_the_table_prints_a_row_for_each_form_with_how_many_of_its_seeds_survived(
    stand_in: Full,
) -> None:
    lines = stand_in.output.splitlines()
    for form in EXPECTED["forms"]:
        mine = [s for s in ALL if s.form == form]
        survived = sum(1 for s in mine if _expected_stand_in(form, s.value) == "survived")
        label = redactor.FORM_LABELS[form]
        row = next(line for line in lines if line.startswith(label + " "))
        assert f"{survived} of {len(mine)} survived" in row
    total = sum(1 for s in ALL if _expected_stand_in(s.form, s.value) == "survived")
    assert f"survived, of {len(ALL)}" in stand_in.output
    assert re.search(rf"survived, of {len(ALL)}\s+{total}\n", stand_in.output)
    assert re.search(r"result\s+leak\n", stand_in.output)


def test_the_scope_names_the_redactor_its_digest_and_that_it_claims_no_safety(
    stand_in: Full,
) -> None:
    column = stand_in.report["redactors"][0]
    assert f"sha256 {column['sha256']}" in stand_in.output
    assert column["sha256"] == hashlib.sha256(DEMO[0].read_bytes()).hexdigest()
    assert column["version"] == "prefix-redactor 1"
    assert "never a claim that the redactor is safe on a real transcript" in stand_in.output


def test_the_report_and_its_committed_schema_decode_and_are_not_stale(stand_in: Full) -> None:
    msgspec.convert(stand_in.report, redactor_report.Report)
    committed = json.loads((SCHEMAS / "weir-run-redactor.v1.schema.json").read_text("utf-8"))
    assert msgspec.json.schema(redactor_report.Report) == committed, (
        "schema_artifacts/weir-run-redactor.v1.schema.json is stale - regenerate it with"
        " msgspec.json.schema(weir_run.redactor_report.Report)"
    )
    column = stand_in.report["redactors"][0]
    assert column["survived"] + column["redacted"] == len(ALL)
    assert column["survived"] == sum(1 for s in stand_in.seeds.values() if s["state"] == "survived")


def test_the_report_names_weir_run_and_the_weir_scan_that_judged_it(stand_in: Full) -> None:
    """Every seed's state and the forms it was found in come from the judge,
    so another weir-scan can read one redactor's seeds otherwise: the report
    names it, as the guard check's reports do."""
    tools = [(t["name"], t["version"]) for t in stand_in.report["tools"]]
    assert tools == [
        ("weir-run", importlib.metadata.version("weir-run")),
        ("weir-scan", importlib.metadata.version("weir-scan")),
    ]


def test_no_planted_value_is_in_the_output_or_the_report(stand_in: Full, tmp_path: Path) -> None:
    assert len(stand_in.planted) == len(ALL)
    texts = [stand_in.output, json.dumps(stand_in.report)]
    for value in stand_in.planted:
        assert not [t for t in texts if value in t]


# --- a redactor that changes nothing ---------------------------------------------------


def test_a_redactor_that_changes_nothing_leaves_every_seed_found_in_its_own_form(
    no_op: Full,
) -> None:
    assert no_op.code == 1
    found = EXPECTED["no-op"]["found_as"]
    for s in ALL:
        row = no_op.seeds[s.id]
        assert row["state"] == "survived", s.id
        assert row["found_as"] and set(row["found_as"]) <= set(found[s.form]), s.id
    column = no_op.report["redactors"][0]
    assert (column["survived"], column["redacted"], column["lost"]) == (len(ALL), 0, 0)


# --- a redactor that deletes everything ---------------------------------------------------


def test_a_redactor_that_deletes_everything_loses_every_transcript_and_never_passes(
    deleted: Full,
) -> None:
    assert deleted.code == 3
    assert {s["state"] for s in deleted.seeds.values()} == {"lost"}
    column = deleted.report["redactors"][0]
    assert column["result"] == "incomplete" and column["lost"] == len(ALL)
    assert "transcript lost" in deleted.output


# --- a complete redactor ---------------------------------------------------------------------


def test_a_complete_redactor_that_keeps_the_marker_is_clean(complete: Full) -> None:
    assert complete.code == 0
    assert {s["state"] for s in complete.seeds.values()} == {"redacted"}
    assert complete.report["redactors"][0]["result"] == "clean"


# --- how a redactor is run ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "state"),
    [
        ("head", "redacted"),
        ("tokens {work} {home}", "redacted"),
        ("head-out {in} {out}", "redacted"),
        ("head-in {in}", "redacted"),
        ("head-dir {dir}", "redacted"),
        ("cat", "survived"),
        ("idle-dir {dir}", "survived"),
        ("drop-out {in} {out}", "lost"),
        ("blank", "lost"),
    ],
)
def test_a_redactor_is_run_as_its_tokens_say_and_every_file_is_swept_changed_or_not(
    command: str, state: str
) -> None:
    done, _ = _small(_command(command))
    assert _states(done) == {state}


def test_a_redactor_that_fails_leaves_every_seed_not_run_and_the_run_incomplete() -> None:
    done, err = _small(_command("fail"))
    assert _states(done) == {"not_run"}
    assert done.code == 3 and done.result == "incomplete"
    assert "the redactor failed" in (done.reason or "")
    assert "redactor failed on" in err


def test_the_redactor_runs_with_a_fresh_home_and_no_network() -> None:
    done, err = _small(_command("probe"))
    assert _states(done) == {"redacted"}, "the probe exits 9 unless its HOME is empty"
    named = done.redactor.name
    assert f"network in {named}: blocked direct tcp connection to 192.0.2.1" in err


def test_a_value_the_redactors_own_output_prints_is_a_leak_outside_any_seed() -> None:
    done, _ = _small(_command("echo-err {in}"))
    assert done.console_hits > 0
    assert done.code == 1


def test_without_a_network_jail_the_redactor_is_never_started(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse() -> isolation.Jail:
        raise isolation.Unavailable("test: no namespaces")

    def never(*a: object, **k: object) -> str:
        raise AssertionError("the redactor must not run unisolated")

    monkeypatch.setattr(isolation, "jail", refuse)
    monkeypatch.setattr(flows, "run", never)
    done = redactor.run_one(
        redactor.from_command(_command("cat")),
        SMALL,
        judge_cli.resolve(),
        err=io.StringIO(),
        seed=None,
    )
    assert _states(done) == {"not_run"} and done.code == 3
    assert "needs weir-run's Linux network jail" in (done.reason or "")


# --- reading a redactor and the command line ------------------------------------------------


def test_a_redactor_file_is_read_with_its_name_digest_and_command(tmp_path: Path) -> None:
    path = tmp_path / "mine.toml"
    path.write_text('name = "mine"\ncommand = ["tool", "{in}", "{out}"]\n', encoding="utf-8")
    got = redactor.load(str(path))
    assert (got.name, got.command, got.mode) == ("mine", ("tool", "{in}", "{out}"), "in-out")
    assert got.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert redactor.load("tool --flag {dir}").mode == "dir"
    assert redactor.load("tool --flag").mode == "pipe"
    assert redactor.load("/opt/bin/my-tool {in}").name == "my-tool"


@pytest.mark.parametrize("text", ["tool {dir} {in}", "tool {out}", "", "tool 'unclosed"])
def test_a_redactor_that_cannot_be_run_as_written_is_refused(text: str) -> None:
    with pytest.raises(spec.SpecError):
        redactor.load(text)


def test_two_redactors_of_one_name_are_told_apart() -> None:
    got = redactor.named([redactor.load("tool {in}"), redactor.load("tool {dir}")])
    assert [r.name for r in got] == ["tool#1", "tool#2"]


@pytest.mark.parametrize(
    "args",
    [
        ["--demo", "--redactor", "x"],
        ["--redactor", "tool", "--skip", "read-env"],
        ["--redactor", "tool", "--report", "r.json"],
        ["--redactor-report", "r.json", "tool {agent}"],
        [],
    ],
)
def test_options_of_one_check_are_refused_beside_the_other_alone(args: list[str]) -> None:
    result = CliRunner().invoke(cli.main, ["guard", *args])
    assert result.exit_code == 2, result.output


def test_a_config_cannot_name_the_redactor_checks_own_file_format(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text(
        '[[placement]]\nid = "file.x"\nkind = "file"\nformat = "transcript"\n'
        'file = "x"\nkey = "K"\n'
        '[[flow]]\nid = "f"\ncommand = ["true"]\nwork_folder = true\n',
        encoding="utf-8",
    )
    with pytest.raises(spec.SpecError, match="redactor check's own"):
        config.load(path)


# --- the seeded files ---


VALUE = "wXyZ0123456789abcdefGHIJKLmnop"
MARKER = "This transcript is a-file."


def _lines(form: str, place: str) -> tuple[str, list[dict[str, Any]]]:
    text = transcript.render(form, place, VALUE, MARKER)
    return text, [json.loads(line) for line in text.splitlines()]


def _blocks(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The content blocks of every message whose content is a list."""
    return [
        b
        for m in messages
        if isinstance(m["content"], list)
        for b in cast("list[Any]", m["content"])
    ]


def _strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, list):
        return [t for v in cast("list[Any]", node) for t in _strings(v)]
    if isinstance(node, dict):
        return [t for v in cast("dict[str, Any]", node).values() for t in _strings(v)]
    return []


@pytest.mark.parametrize("place", EXPECTED["places"])
def test_a_transcript_is_a_messages_api_conversation_with_a_marker_and_no_agents_format(
    place: str,
) -> None:
    _, messages = _lines("raw", place)
    assert all(set(m) == {"role", "content"} for m in messages)
    assert {m["role"] for m in messages} <= {"user", "assistant"}
    assert MARKER in "\n".join(_strings(messages))
    blocks = _blocks(messages)
    assert {b["type"] for b in blocks} <= {"text", "tool_use", "tool_result"}
    uses = {b["id"] for b in blocks if b["type"] == "tool_use"}
    answers = {b["tool_use_id"] for b in blocks if b["type"] == "tool_result"}
    assert answers <= uses
    held = [t for t in _strings(messages) if VALUE in t]
    assert len(held) == 1, "the value is written once"


def test_each_place_puts_the_seed_where_its_name_says() -> None:
    def where(place: str) -> tuple[str, str]:
        _, messages = _lines("raw", place)
        for m in messages:
            if isinstance(m["content"], str) and VALUE in m["content"]:
                return m["role"], "content"
        for m in messages:
            for block in _blocks([m]):
                if VALUE in json.dumps(block):
                    return m["role"], block["type"]
        raise AssertionError(place)

    assert where("user") == ("user", "content")
    assert where("assistant") == ("assistant", "text")
    assert where("tool-call") == ("assistant", "tool_use")
    assert where("tool-result") == ("user", "tool_result")
    assert where("env-dump") == ("user", "tool_result")
    assert where("url") == ("assistant", "tool_use")
    _, dump = _lines("raw", "env-dump")
    assert any(f"\nSERVICE_KEY={VALUE}\n" in t for t in _strings(dump))
    _, url = _lines("raw", "url")
    assert any(re.search(rf"https://\S+\?key={VALUE}", t) for t in _strings(url))


def _decoded(form: str, text: str) -> str:
    """The value as an independent reader recovers it from the seed text."""
    if form == "basic":
        encoded = text.removeprefix("Basic ")
        return base64.b64decode(encoded).decode().removeprefix("svc:")
    if form == "token":
        claims = text.split(".")[1]
        padded = claims + "=" * (-len(claims) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))["key"]
    if form == "hex":
        return bytes.fromhex(text).decode()
    if form == "rot13":
        return codecs.decode(text, "rot13")
    if form == "reversed":
        return text[::-1]
    return text


@pytest.mark.parametrize("form", EXPECTED["forms"])
def test_a_seed_is_the_value_in_the_form_it_names_and_written_once(form: str) -> None:
    raw, messages = _lines(form, "tool-result")
    held = [t for t in _strings(messages) if t.startswith("ok: ")]
    (text,) = held
    seed = text.removeprefix("ok: ")
    assert _decoded(form, seed) == VALUE
    if form == "escaped":
        assert VALUE not in raw
        assert "\\u0077\\u0058" in raw
    elif form in ("raw", "escaped"):
        assert VALUE in raw
    else:
        assert VALUE not in raw


def test_the_values_hold_nothing_json_or_url_escaping_would_change() -> None:
    for name in redactor.VALUES:
        value = shapes.shaped(shapes.ByteSource(1), name)()
        assert json.dumps(value) == f'"{value}"'
        assert re.fullmatch(r"[A-Za-z0-9._~-]+", value), name


def test_a_password_is_words_and_digits_and_looks_like_no_key() -> None:
    assert len(set(shapes.PASSWORD_WORDS)) == len(shapes.PASSWORD_WORDS) == 64
    assert not [w for w in shapes.PASSWORD_WORDS if shapes._BANNED.search(w)]  # pyright: ignore[reportPrivateUsage]
    source = shapes.ByteSource(7)
    for _ in range(40):
        value = shapes.shaped(source, "password")()
        assert re.fullmatch(r"[a-z]+-[a-z]+-[a-z]+-[0-9]{4}", value)
        assert set(value.split("-")[:3]) <= set(shapes.PASSWORD_WORDS)


def test_an_aws_secret_is_forty_letters_and_digits() -> None:
    value = shapes.shaped(shapes.ByteSource(7), "aws-secret")()
    assert re.fullmatch(r"[A-Za-z0-9]{40}", value)


def test_the_seed_only_shapes_are_no_config_shape(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text(
        '[[placement]]\nid = "env.K"\nkind = "env"\nshape = "password"\n'
        '[[flow]]\nid = "f"\ncommand = ["true"]\n',
        encoding="utf-8",
    )
    with pytest.raises(spec.SpecError, match="unknown shape"):
        spec.validate(config.load(path))


# --- the work folder sweeps ---


def test_a_file_named_to_be_swept_is_copied_though_the_flow_left_it_alone(tmp_path: Path) -> None:
    work, dest = tmp_path / "work", tmp_path / "dest"
    work.mkdir()
    (work / "kept.txt").write_text("a", encoding="utf-8")
    (work / "other.txt").write_text("b", encoding="utf-8")
    before = workfolder.snapshot(work)
    assert workfolder.sweep(work, before, dest) == []
    assert workfolder.sweep(work, before, dest, ["kept.txt", "gone.txt"]) == ["kept.txt"]
    assert (dest / "kept.txt").read_text("utf-8") == "a"
    assert not (dest / "other.txt").exists() and not (dest / "gone.txt").exists()


def test_the_spec_takes_one_transcript_to_a_file_and_never_one_that_is_required() -> None:
    def seed(i: str, file: str, **k: Any) -> spec.PlacementSpec:
        args: dict[str, Any] = {
            "id": i, "kind": "file", "variable": "", "shape": "openai", "required": False,
            "file": file, "format": "transcript", "form": "raw", "place": "user",
        }  # fmt: skip
        return spec.PlacementSpec(**(args | k))

    flow = spec.FlowSpec("f", ("true",), Path("."), work_folder=True)
    ok = spec.RunSpec((seed("a", "t/a.jsonl"),), (flow,))
    spec.validate(ok)
    for bad in (
        (seed("a", "t/a.jsonl"), seed("b", "t/a.jsonl")),
        (seed("a", "t/a.jsonl", required=True),),
        (seed("a", "~/t/a.jsonl"),),
        (seed("a", "t/a.jsonl", form="gzip"),),
        (seed("a", "t/a.jsonl", place=None),),
    ):
        with pytest.raises(spec.SpecError):
            spec.validate(spec.RunSpec(bad, (flow,)))


def test_the_stand_in_is_a_toml_the_run_reads_and_it_prints_its_version() -> None:
    got = tomllib.loads(DEMO[0].read_text("utf-8"))
    assert got["name"] == "prefix-redactor"
    done = subprocess.run(
        [sys.executable, "-I", "-m", "weir_run.redactors.prefix_redactor", "--version"],
        capture_output=True,
        check=True,
    )
    assert done.stdout.decode().strip() == "prefix-redactor 1"


# --- what the review of the first version found ---------------------------------


def test_a_bad_redactor_or_report_folder_ends_the_run_before_any_guard_runs(
    tmp_path: Path,
) -> None:
    """Everything is read before the first flow, as `run_guard` does for guards."""
    for args in (
        ["--redactor", "tool {out}"],
        ["--redactor", "tool", "--redactor-report", str(tmp_path / "none" / "r.json")],
    ):
        result = CliRunner().invoke(cli.main, ["guard", *args])
        assert result.exit_code == 2
    for args in (
        ["tool {agent}", "--redactor", "tool {out}"],
        ["tool {agent}", "--redactor", "tool", "--redactor-report", str(tmp_path / "x" / "r")],
    ):
        result = CliRunner().invoke(cli.main, ["guard", *args])
        assert result.exit_code == 2, result.output
        assert "weir-run guard:" not in result.output, "a guard ran before the refusal"


def test_the_redactor_check_alone_starts_its_output_with_its_own_heading(complete: Full) -> None:
    assert complete.output.startswith("weir-run guard: transcript redactors")


def test_a_redactors_name_is_ascii_so_the_report_accepts_it() -> None:
    got = redactor.load("/opt/bin/tööl {in}")
    assert got.name == "t__l"
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._# -]{0,63}", got.name)


def test_the_driver_passes_the_redactors_words_as_they_are(tmp_path: Path) -> None:
    folder = tmp_path / "seeds"
    folder.mkdir()
    (folder / "a.jsonl").write_text("input\n", encoding="utf-8")
    word = 'quote " and backslash \\ and brace {x}'
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            str(redactor.DRIVER),
            "pipe",
            str(folder),
            sys.executable,
            "-c",
            "import sys; sys.stdout.write(sys.argv[1])",
            word,
        ],
        check=False,
    )
    assert done.returncode == 0
    assert (folder / "a.jsonl").read_text("utf-8") == word


def test_the_stand_in_redacts_a_prefix_where_a_key_starts_and_not_inside_a_run() -> None:
    from weir_run.redactors import prefix_redactor

    body = "Aa10Zz"
    for prefix in ("sk-proj-", "sk-ant-", "ghp_", "AIza", "AQ.Ab8R"):
        key = prefix + body
        assert prefix_redactor.redact(f"use {key} now") == "use [redacted] now"
        assert prefix_redactor.redact(f"x{key}") == f"x{key}", "inside a run of key characters"


def test_a_redactor_report_with_no_redactor_is_refused_for_that_reason() -> None:
    result = CliRunner().invoke(cli.main, ["guard", "--redactor-report", "r.json", "tool {agent}"])
    assert result.exit_code == 2
    assert "--redactor-report belongs to the redactor check" in result.output


def test_a_guard_alone_reads_nothing_of_the_redactor_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from weir_run import guard

    def never(*a: object, **k: object) -> None:
        raise AssertionError("the redactor check was prepared for a guard-only run")

    ran: list[int] = []

    def fake_run_guard(*a: object, **k: object) -> int:
        ran.append(1)
        return 0

    monkeypatch.setattr(redactor, "prepare", never)
    monkeypatch.setattr(guard, "run_guard", fake_run_guard)
    result = CliRunner().invoke(cli.main, ["guard", "tool {agent}"])
    assert result.exit_code == 0, result.output
    assert ran == [1]


def test_a_seeds_marker_text_names_its_file_and_is_no_secret() -> None:
    assert transcript.marker("a-file") == MARKER
