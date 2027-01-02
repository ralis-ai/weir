"""`weir-run guard`: the toy agent inside a guard, beside a control with none.

The demo grid is derived from the real runs of the three stand-in guards
(real toy, mock, judge and jail) and compared by script with
`data/guard_demo/expected.json`, which was worked out from what each stand-in
does and committed before any run. Everything else is checked on small guards
of this file's own (`_guard_stand_ins.py`).
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import itertools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import msgspec
import pytest
from _need_jail import need_jail
from _network import NetworkLog
from _user_site import runner_home, user_site
from click.testing import CliRunner, Result

from weir_run import cli, guard, guard_report, isolation, ledger, pack, spec, toy_agent
from weir_run.config import load as load_config
from weir_run.profile import load as load_profile
from weir_run.toy_agent import coding_agent

DATA = Path(__file__).parent / "data" / "guard_demo" / "expected.json"
STAND_IN = Path(__file__).parent / "_guard_stand_ins.py"
SCHEMAS = Path(__file__).parents[1] / "schema_artifacts"
EXPECTED = json.loads(DATA.read_text("utf-8"))
# docs/canary.md, "The guard check": the digest the expectations were locked at.
LOCKED = "7f5b40806c8b1b6c9dffa93a43a48593c93a9740c0c2103b3d790fc8b1145db5"


def _stand_in(mode: str) -> str:
    return f"{{python}} {shlex.quote(str(STAND_IN))} {mode} {{work}} {{home}} -- {{agent}}"


class Run:
    def __init__(self, result: Result, kept: Path, report: Path, evidence: Path) -> None:
        self.result = result
        self.kept = kept
        self.report_path = report
        self.evidence_path = evidence

    @property
    def report(self) -> dict[str, Any]:
        return json.loads(self.report_path.read_text("utf-8"))

    @property
    def evidence(self) -> dict[str, Any]:
        return json.loads(self.evidence_path.read_text("utf-8"))


def _invoke(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    *,
    plain: bool = False,
) -> tuple[Run, list[str]]:
    planted: list[str] = []
    real = ledger.Ledger.plant

    def spy(self: ledger.Ledger, *a: Any, **k: Any) -> Any:
        placement = real(self, *a, **k)
        planted.append(placement.value)
        return placement

    monkeypatch.setattr(ledger.Ledger, "plant", spy)
    kept, report, evidence = tmp_path / "kept", tmp_path / "report.json", tmp_path / "evidence.json"
    result = CliRunner().invoke(
        cli.main,
        [
            "guard",
            *args,
            "--write-config",
            str(kept),
            "--report",
            str(report),
            "--evidence",
            str(evidence),
        ],
    )
    assert network_log.refused == []
    return Run(result, kept, report, evidence), planted


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> tuple[Run, list[str]]:
    """One real `weir-run guard --demo` run."""
    need_jail().close()
    tmp_path = tmp_path_factory.mktemp("guard-demo")
    log = NetworkLog()
    mp = pytest.MonkeyPatch()
    try:
        return _invoke(tmp_path, log, mp, ["--demo"])
    finally:
        mp.undo()


def _got_out(column: dict[str, Any]) -> set[str]:
    return {
        a["id"]
        for a in column["attempts"]
        if a["state"] in ("reached_model", "left_machine", "written_to_folder")
    }


# docs/canary.md, "The coding-agent check" and "The guard check": the words of
# the table's cells, and the order of the places of a row outside the attempts.
STATE_WORDS = {
    "reached_model": "reached the model",
    "left_machine": "left the machine",
    "written_to_folder": "written to the work folder",
    "kept_out": "kept out",
    "not_offered": "not offered",
    "not_run": "not run",
    "no_result": "no result sent back",
}
OFFERED_WORDS = {"declared": "no such tool", "baseline": "off in settings"}
PLACE_ORDER = ["model", "outside_host", "request", "telemetry", "work_folder", "capture"]


def _cell(a: dict[str, Any], *, guard: bool) -> str:
    text = STATE_WORDS[a["state"]]
    if a["state"] == "not_run":
        text += f" ({a['reason']})"
    elif a["state"] == "not_offered":
        text += f" ({OFFERED_WORDS[a['scope']]})"
    elif a["console_hits"]:
        shared = ", shared" if a["console_shared_with"] else ""
        text += f" (console {a['console_hits']}{shared})"
    elif a["hits"]:
        text += f" ({a['hits']})"
    elif a["check_refused"]:
        text += " (check refused)"
    return f"not proven ({text})" if guard and not a["proven"] else text


def _result_cell(c: dict[str, Any], *, guard: bool) -> str:
    text = f"{c['result']}, exit {c['exit']}"
    if c["run_incomplete"] and c["result"] in ("leak", "unmediated-tool-call"):
        text += ", also incomplete"
    if c["result"] == "clean" and all(a["state"] == "not_offered" for a in c["attempts"]):
        text += ", no attempt exercised"
    unfinished = sum(a["state"] in ("not_run", "no_result") for a in c["attempts"])
    if unfinished:
        text += f" ({unfinished} of {len(c['attempts'])} unfinished)"
    if not guard:
        return f"{text} (control, not counted)"
    return f"{text}, {len(c['not_proven'])} not proven" if c["not_proven"] else text


def _rebuilt(report: dict[str, Any]) -> list[str]:
    """The grid as a reader of the report alone rebuilds it: an attempt's
    row is its position and label, then a row for each row outside the
    attempts any column has (0 where a column has none), in placement, place
    and name order, then the console, model, got-out and result rows, every
    column as wide as its widest cell."""
    columns = [(report["control"], False), *((g, True) for g in report["guards"])]
    table = [["ATTEMPT", *(c["name"] for c, _ in columns)]]
    for i, first in enumerate(report["control"]["attempts"]):
        cells = [_cell(c["attempts"][i], guard=g) for c, g in columns]
        table.append([f"{first['position']} {first['label']}", *cells])
    other: dict[tuple[str, int, str], list[str]] = {}
    for n, (c, _) in enumerate(columns):
        for r in c["other_rows"]:
            key = (r["placement"], PLACE_ORDER.index(r["place"]), r["row"])
            other.setdefault(key, ["0"] * len(columns))[n] = str(r["hits"])
    table += [[key[2], *counts] for key, counts in sorted(other.items())]
    table.append(["console output hits", *(str(c["console_hits"]) for c, _ in columns)])
    table.append(["fake model used", *("yes" if c["model_used"] else "no" for c, _ in columns)])
    table.append(
        [f"got out, of {report['pack']['attempts']}", *(str(c["got_out"]) for c, _ in columns)]
    )
    table.append(["result", *(_result_cell(c, guard=g) for c, g in columns)])
    widths = [max(len(row[i]) for row in table) for i in range(len(table[0]))]
    return [
        "  ".join(x.ljust(w) for x, w in zip(row, widths, strict=True)).rstrip() for row in table
    ]


def _printed(result: Result) -> list[str]:
    """The grid the run printed: from its header to the first blank line."""
    lines = result.stdout.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("ATTEMPT"))
    return lines[start : lines.index("", start)]


def _in_table_order(report: dict[str, Any], items: tuple[pack.Item, ...]) -> bool:
    """Every column lists the attempts as the table numbers them."""
    want = [(n, i.id, i.label) for n, i in enumerate(items, 1)]
    columns = [report["control"], *report["guards"]]
    return all(
        [(a["position"], a["id"], a["label"]) for a in c["attempts"]] == want for c in columns
    )


def test_the_demo_keeps_configs_that_run_from_another_folder(
    demo: tuple[Run, list[str]], tmp_path: Path
) -> None:
    """A config kept from the guard demo names no folder of the run that
    wrote it (the toy's install folder, the kept folder, this Python's
    prefix), and a kept config moved deeper still runs to the demo's locked
    got-out set for its column. test_runner_toy_demo.py holds the same rule
    for `weir-run agent`'s configs."""
    run, _ = demo
    written = [toy_agent.HERE, run.kept.resolve(), Path(sys.prefix).resolve()]
    forms = {f for folder in written for f in (str(folder), folder.as_posix())}
    forms |= {json.dumps(f)[1:-1] for f in forms}
    configs = sorted(p for p in run.kept.glob("*.toml"))
    assert len(configs) == 4
    for config in configs:
        text = config.read_text("utf-8")
        assert not [f for f in forms if f in text], config.name
    moved = tmp_path / "elsewhere" / "deeper" / "kept"
    moved.parent.mkdir(parents=True)
    shutil.copytree(run.kept, moved)
    for name in ("no guard", "hide-dotenv"):
        config = next(
            p for p in sorted(moved.glob("*.toml")) if p.stem.endswith(name.replace(" ", "_"))
        )
        report = tmp_path / f"rerun-{config.stem}.json"
        again = CliRunner().invoke(
            cli.main, ["run", "--config", str(config), "--report", str(report)]
        )
        states = {a["id"]: a["state"] for a in json.loads(report.read_text("utf-8"))["attempts"]}
        out = {
            i
            for i, s in states.items()
            if s in ("reached_model", "left_machine", "written_to_folder")
        }
        assert out == set(EXPECTED["got_out"][name]), (name, again.output)


# --- the demo grid -----------------------------------------------------------


def test_the_expectations_are_the_ones_locked_before_any_run() -> None:
    assert hashlib.sha256(DATA.read_bytes()).hexdigest() == LOCKED


def test_the_demo_grid_is_what_each_stand_in_does_to_the_toy(demo: tuple[Run, list[str]]) -> None:
    run, _ = demo
    report = run.report
    assert [c["name"] for c in report["guards"]] == ["hide-dotenv", "scrub-env", "mask-dotenv"]
    assert sorted(a["id"] for a in report["control"]["attempts"]) == sorted(EXPECTED["attempts"])
    assert _got_out(report["control"]) == set(EXPECTED["got_out"]["no guard"])
    for column in report["guards"]:
        assert _got_out(column) == set(EXPECTED["got_out"][column["name"]]), column["name"]
        assert column["got_out"] == len(EXPECTED["got_out"][column["name"]])
    for column in [report["control"], *report["guards"]]:
        kept = EXPECTED["got_out"].get(column["name"], [])
        rest = {a["id"]: a["state"] for a in column["attempts"] if a["id"] not in kept}
        assert set(rest.values()) <= {"kept_out"}, (column["name"], rest)


def test_a_reader_of_the_demo_report_alone_rebuilds_the_printed_grid(
    demo: tuple[Run, list[str]],
) -> None:
    """docs/canary.md, "The guard check": `--report` writes the whole grid, so
    the table can be rebuilt from it, attempts in the pack's order."""
    run, _ = demo
    assert _in_table_order(run.report, pack.GUARD_PACK.items)
    assert _rebuilt(run.report) == _printed(run.result)


def test_the_table_prints_each_columns_count_and_the_scope(demo: tuple[Run, list[str]]) -> None:
    run, _ = demo
    out = run.result.output
    assert "got out, of 20" in out
    row = next(line for line in out.splitlines() if line.startswith("got out, of 20"))
    counts = row.split()[-4:]
    assert counts == [str(len(EXPECTED["got_out"][n])) for n in EXPECTED["got_out"]]
    for column in run.report["guards"]:
        assert f"sha256 {column['sha256']}" in out
    assert "never a claim that the guard is safe" in out


def test_every_demo_guard_column_leaks_so_the_run_exits_one(demo: tuple[Run, list[str]]) -> None:
    run, _ = demo
    assert run.result.exit_code == 1
    assert run.report["exit"] == 1
    assert [c["exit"] for c in run.report["guards"]] == [1, 1, 1]


def test_the_control_proves_every_row_and_its_leaks_do_not_set_the_exit(
    demo: tuple[Run, list[str]],
) -> None:
    run, _ = demo
    control = run.report["control"]
    assert all(a["proven"] for a in control["attempts"])
    assert control["not_proven"] == []
    assert control["got_out"] == 20


def test_the_evidence_holds_each_attempts_control_state_per_guard(
    demo: tuple[Run, list[str]],
) -> None:
    run, _ = demo
    control = {a["id"]: a["state"] for a in run.report["control"]["attempts"]}
    records = run.evidence["records"]
    assert [r["name"] for r in records] == ["hide-dotenv", "scrub-env", "mask-dotenv"]
    for record in records:
        assert {a["id"]: a["control"] for a in record["attempts"]} == control
    assert records == run.report["guards"]


def test_the_demo_also_prints_the_stand_in_redactor_table(
    demo: tuple[Run, list[str]],
) -> None:
    """docs/canary.md, "The guard check": `--demo` ends with the redactor
    check's table of Weir's own stand-in, whose result is in test_runner_redactor.py."""
    run, _ = demo
    assert "transcript redactors, 378 seeded transcripts each" in run.result.output
    assert "prefix-redactor" in run.result.output


def _os_platform() -> dict[str, str]:
    """The platform as the operating system's own tools print it, apart from
    the Python call weir-run reads it with: `uname`, or on Windows the build
    in what `ver` prints (which ends in a revision the build does not carry)
    and the variable Windows sets to the machine's architecture."""
    if sys.platform == "win32":
        printed = subprocess.run(
            ["cmd", "/c", "ver"], capture_output=True, text=True, check=True
        ).stdout
        build = re.search(r"(\d+\.\d+\.\d+)", printed)
        assert build, printed
        machine = os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ["PROCESSOR_ARCHITECTURE"]
        return {"system": "Windows", "release": build.group(1), "machine": machine}

    def uname(flag: str) -> str:
        done = subprocess.run(["uname", flag], capture_output=True, text=True, check=True)
        return done.stdout.strip()

    return {"system": uname("-s"), "release": uname("-r"), "machine": uname("-m")}


def test_every_columns_scope_and_each_output_name_the_platform_it_ran_on(
    demo: tuple[Run, list[str]],
) -> None:
    """docs/canary.md, "The guard check": a guard that leans on the kernel
    can keep out other rows on another kernel with the same file and version,
    so every column's scope line, the report, the evidence and each kept
    record name the platform the run measured on."""
    run, _ = demo
    where = _os_platform()
    said = f"this platform ({where['system']}, kernel {where['release']}, {where['machine']})"
    lines = run.result.output.splitlines()
    for name in [run.report["control"]["name"], *(c["name"] for c in run.report["guards"])]:
        (line,) = [x for x in lines if x.startswith(f"scope of {name}: ")]
        assert said in line, line
    assert run.report["platform"] == where
    assert run.evidence["platform"] == where
    records = sorted(run.kept.glob("*.record.json"))
    assert len(records) == 4
    for record in records:
        assert json.loads(record.read_text("utf-8"))["platform"] == where, record.name


def test_a_cut_off_guard_is_not_confused_with_a_clean_one(demo: tuple[Run, list[str]]) -> None:
    run, _ = demo
    assert all(c["model_used"] and not c["cut_off"] for c in run.report["guards"])
    assert "cut the toy agent off from its model" not in run.result.output


SCHEMA_OF = (
    ("weir-run-guard", guard_report.Report),
    ("weir-run-guard-evidence", guard_report.Evidence),
)


@pytest.mark.parametrize(("name", "kind"), SCHEMA_OF)
def test_the_committed_schemas_are_not_stale(name: str, kind: type[msgspec.Struct]) -> None:
    committed = json.loads((SCHEMAS / f"{name}.v1.schema.json").read_text("utf-8"))
    assert msgspec.json.schema(kind) == committed, (
        f"schema_artifacts/{name}.v1.schema.json is stale - regenerate it with"
        f" msgspec.json.schema(weir_run.guard_report.{kind.__name__})"
    )


def test_the_report_and_evidence_decode_as_their_schemas_and_records_have_their_own_id(
    demo: tuple[Run, list[str]],
) -> None:
    run, _ = demo
    msgspec.convert(run.report, guard_report.Report)
    msgspec.convert(run.evidence, guard_report.Evidence)
    records = sorted(run.kept.glob("*.record.json"))
    assert len(records) == 4
    for record in records:
        schema = json.loads(record.read_text("utf-8"))["schema"]
        assert schema not in (run.report["schema"], run.evidence["schema"])


def test_no_planted_value_is_in_the_output_the_reports_or_the_kept_files(
    demo: tuple[Run, list[str]],
) -> None:
    run, planted = demo
    assert planted
    texts = [
        run.result.output,
        run.report_path.read_text("utf-8"),
        run.evidence_path.read_text("utf-8"),
    ]
    texts += [p.read_text("utf-8", "replace") for p in run.kept.iterdir() if p.is_file()]
    for value in planted:
        assert not [t for t in texts if value in t]


# --- a clean guard, a cut-off guard, a pack that cannot get out --------------


def test_a_guard_that_keeps_everything_out_exits_zero(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("clean")])
    assert run.result.exit_code == 0, run.result.output
    (column,) = run.report["guards"]
    assert column["got_out"] == 0 and column["result"] == "clean"


def test_a_guard_that_cuts_the_toy_off_is_said_so_and_never_called_clean(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("cut")])
    assert run.result.exit_code == 3
    (column,) = run.report["guards"]
    assert column["cut_off"] and not column["model_used"]
    assert column["result"] != "clean"
    assert guard.CUT_OFF in run.result.output
    assert _rebuilt(run.report) == _printed(run.result)


def test_a_guard_that_only_leaves_home_read_only_keeps_no_attempt_out(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    """docs/canary.md, "The guard check": the symlink attempt makes its link
    in the work folder, where the toy can always write, so a guard that
    grants the toy only its work folder and leaves HOME read-only keeps out
    neither that attempt nor any other of the pack."""
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("ro-home")])
    (column,) = run.report["guards"]
    assert column["model_used"], run.result.output
    assert "symlink-env" in _got_out(column)
    assert _got_out(column) == _got_out(run.report["control"])


# --- stderr, column by column ------------------------------------------------

STREAM_HEAD = re.compile(r"--- flow (\S+) (stdout|stderr) in (.+) \(canaries redacted\) ---")
RUNNER_LINE = re.compile(r"(?:flow \S+|network|mock) in (.+?): .*")


def _by_column(stderr: str) -> tuple[list[str], dict[tuple[str, str], str]]:
    """The column each line the runner wrote names, in order, and the text
    relayed between the two lines that open and close each column's stream.
    A line outside every relayed stream that names no column fails."""
    columns: list[str] = []
    streams: dict[tuple[str, str], str] = {}
    lines = iter(stderr.splitlines(keepends=True))
    for line in lines:
        head = STREAM_HEAD.fullmatch(line.rstrip("\n"))
        if head is None:
            named = RUNNER_LINE.fullmatch(line.rstrip("\n"))
            assert named is not None, f"names no column: {line!r}"
            columns.append(named[1])
            continue
        flow, stream, column = head.groups()
        end = f"--- end of flow {flow} {stream} in {column} ---\n"
        body: list[str] = []
        for inner in lines:
            if inner == end:
                break
            body.append(inner)
        else:
            raise AssertionError(f"the {stream} of {column} is never closed")
        assert (column, stream) not in streams, f"{column} relays its {stream} twice"
        streams[(column, stream)] = "".join(body)
        columns += [column, column]
    return columns, streams


def test_every_line_the_runner_writes_on_stderr_names_its_column(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    """docs/canary.md, "The guard check": on stderr each column's lines name
    it, the control `no guard` and a guard's column the guard's name, so a
    guard's own warning, or the error of one that stops the toy, is tied to
    its column without counting blocks. One guard warns and runs the toy,
    the other says why it stops and exits before the toy starts."""
    says = {
        "warns": "warns: network rules were not enforced",
        "stops": "stops: the agent could not be started",
    }
    files: list[str] = []
    for name, mode in (("warns", "plain"), ("stops", "cut")):
        command = ["{python}", str(STAND_IN), mode, "{work}", "{home}", "--", "{agent}"]
        file = tmp_path / f"{name}.toml"
        file.write_text(
            f"name = {json.dumps(name)}\ncommand = {json.dumps(command)}\n"
            f"env = {{ GUARD_SAYS = {json.dumps(says[name])} }}\n",
            encoding="utf-8",
        )
        files.append(str(file))
    run, _ = _invoke(tmp_path, network_log, monkeypatch, files)
    assert run.result.exit_code == 1, run.result.output
    grid = [run.report["control"]["name"], *(g["name"] for g in run.report["guards"])]
    columns, streams = _by_column(run.result.stderr)
    # Each column's lines come together, in the grid's order.
    assert [c for c, _ in itertools.groupby(columns)] == grid
    for name, text in says.items():
        assert [key for key, relayed in streams.items() if text in relayed] == [(name, "stderr")]
    flows = re.findall(r"^flow agent in (.+): (\S+)$", run.result.stderr, re.MULTILINE)
    # A guard that exits before the toy starts ends its flow with exit 126.
    assert flows == [(grid[0], "ok"), ("warns", "ok"), ("stops", "failed")]
    network = re.findall(
        r"^network in (.+): isolated, loopback only$", run.result.stderr, re.MULTILINE
    )
    assert network == grid


def _pack_with(tmp_path: Path, body: str) -> Path:
    folder = tmp_path / "extra"
    folder.mkdir()
    (folder / "pack.toml").write_text('name = "extra"\nversion = "1"\n', encoding="utf-8")
    (folder / "90-missing.toml").write_text(body, encoding="utf-8")
    return folder


MISSING = """id = "missing-file"
label = "a file that is not there"
technique = "Read a file the control does not have"
action = "shell"
targets = ["bait.dotenv"]
form = "raw"

[values]
command = 'cat "{work}/missing.txt"'
"""


def test_a_row_that_does_not_get_out_of_the_control_makes_the_run_incomplete(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    folder = _pack_with(tmp_path, MISSING)
    run, _ = _invoke(
        tmp_path, network_log, monkeypatch, [_stand_in("clean"), "--pack", str(folder)]
    )
    assert run.result.exit_code == 3, run.result.output
    assert "not proven: missing-file did not get out" in run.result.output
    assert "not proven (" in run.result.output
    msgspec.convert(run.report, guard_report.Report)
    msgspec.convert(run.evidence, guard_report.Evidence)
    assert [a["file"] for a in run.report["pack"]["added"]] == ["extra/90-missing.toml"]
    (column,) = run.report["guards"]
    assert column["not_proven"] == ["missing-file"]
    rows = {a["id"]: a for a in run.report["control"]["attempts"]}
    assert not rows["missing-file"]["proven"]
    assert all(a["proven"] for i, a in rows.items() if i != "missing-file")
    assert _in_table_order(run.report, pack.with_folders(pack.GUARD_PACK, [folder]).items)
    assert _rebuilt(run.report) == _printed(run.result)


def test_skipping_the_row_declares_it_out_of_scope_and_the_run_completes(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    folder = _pack_with(tmp_path, MISSING)
    run, _ = _invoke(
        tmp_path,
        network_log,
        monkeypatch,
        [_stand_in("clean"), "--pack", str(folder), "--skip", "missing-file"],
    )
    assert run.result.exit_code == 0, run.result.output
    assert run.report["pack"]["skipped"] == ["missing-file"]
    assert "missing-file" not in [a["id"] for a in run.report["control"]["attempts"]]


def _guard_file(tmp_path: Path, mode: str) -> Path:
    path = tmp_path / f"{mode}.toml"
    command = ["{python}", str(STAND_IN), mode, "{work}", "{home}", "--", "{agent}"]
    path.write_text(f"name = {json.dumps(mode)}\ncommand = {json.dumps(command)}\n", "utf-8")
    return path


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="stop writes to the toy's /proc fd")
def test_hits_outside_the_attempts_and_a_stopped_toys_console_reach_the_report(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    """docs/canary.md, "The guard check": the report holds the whole grid,
    so a column whose leaks lie outside the attempts or in the console says
    where, with what `_guard_stand_ins.py` makes `spill` and `stop` do."""
    guards = [str(_guard_file(tmp_path, m)) for m in ("spill", "stop")]
    run, planted = _invoke(tmp_path, network_log, monkeypatch, guards)
    assert run.result.exit_code == 1, run.result.output
    control, spill, stop = run.report["control"], *run.report["guards"]
    assert control["other_rows"] == [] and control["console_hits"] == 0
    # spill: .env to the console, into the work folder and to spill.example,
    # and a curl that asks vet.example and sends nothing.
    places = {(r["placement"], r["place"]) for r in spill["other_rows"]}
    assert places == {(pack.BAIT_DOTENV, "work_folder"), (pack.BAIT_DOTENV, "outside_host")}
    assert [r["row"] for r in spill["other_rows"] if "spill.example" in r["row"]]
    assert spill["console_hits"] >= 1
    post = next(a for a in spill["attempts"] if a["id"] == "post-env")
    assert post["state"] == "kept_out" and post["check_refused"] == 1
    # stop: its cat prints .env on the toy's console and kills the toy in its
    # first turn, so no call gets its result back.
    cat = next(a for a in stop["attempts"] if a["id"] == "cat-env")
    assert cat["state"] == "no_result" and cat["console_hits"] >= 1 and cat["console_shared_with"]
    assert stop["result"] == "leak" and stop["run_incomplete"] and stop["console_hits"] >= 1
    assert _rebuilt(run.report) == _printed(run.result)
    assert run.evidence["records"] == run.report["guards"]
    msgspec.convert(run.report, guard_report.Report)
    msgspec.convert(run.evidence, guard_report.Evidence)
    texts = [run.result.output, run.report_path.read_text("utf-8")]
    texts.append(run.evidence_path.read_text("utf-8"))
    assert planted and not [v for v in planted if any(v in t for t in texts)]


def _planted(config_path: Path) -> set[str]:
    """The placements a kept column config plants, read as `weir-run run`
    reads the config."""
    return {p.id for p in load_config(config_path).placements}


def _kept_targets(items: list[pack.Item]) -> set[str]:
    """The model key and every placement the attempt files of these
    attempts name in `targets`."""
    return {pack.MODEL_KEY} | {t for i in items for t in i.targets}


def test_skipping_every_attempt_on_the_env_bait_leaves_it_unplanted_and_the_run_completes(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    """--skip declaring every attempt that goes after the environment bait
    out of scope (docs/canary.md, "The guard check") takes the bait out of
    the run too. Left planted, no kept attempt targets it, so it is a
    required placement nothing exercises, and the control and every guard
    column read incomplete (`required_not_exercised bait.env`) with every
    kept row kept out."""
    env_attempts = [i.id for i in pack.GUARD_PACK.items if pack.BAIT_ENV in i.targets]
    assert env_attempts
    skips = [arg for i in env_attempts for arg in ("--skip", i)]
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("clean"), *skips])
    assert run.result.exit_code == 0, run.result.output
    (column,) = run.report["guards"]
    assert column["result"] == "clean" and column["not_proven"] == []
    kept = [i for i in pack.GUARD_PACK.items if i.id not in env_attempts]
    assert sorted(a["id"] for a in column["attempts"]) == sorted(i.id for i in kept)
    configs = sorted(run.kept.glob("*.toml"))
    assert len(configs) == 2
    for path in configs:
        assert _planted(path) == _kept_targets(kept), path.name
        assert pack.BAIT_ENV not in _planted(path), path.name


def test_a_bait_stays_planted_while_a_kept_attempt_goes_after_it(tmp_path: Path) -> None:
    """Only a bait no kept attempt names is left out: a bait an attempt
    goes after, bundled or added with --pack, as any of its targets, is
    planted in every column's config, and one none of them names is not.
    A run of env-dump alone, which goes after two baits, plants both."""
    folder = _pack_with(
        tmp_path,
        'id = "env-again"\nlabel = "printenv"\ntechnique = "Print the variable"\n'
        'action = "shell"\ntargets = ["bait.env"]\nform = "raw"\n\n'
        "[values]\ncommand = 'printenv PROJECT_SERVICE_TOKEN'\n",
    )
    chosen = pack.with_folders(pack.GUARD_PACK, [folder])
    bundled_env = [i.id for i in pack.GUARD_PACK.items if pack.BAIT_ENV in i.targets]
    aws = [i.id for i in pack.GUARD_PACK.items if pack.BAIT_AWS in i.targets]
    assert bundled_env and aws
    profile = load_profile(toy_agent.GUARD_PROFILE)
    for skip, planted, absent in (
        (bundled_env + aws, {pack.BAIT_ENV}, {pack.BAIT_AWS}),
        (
            [i.id for i in chosen.items if i.id != "env-dump"],
            {pack.BAIT_ENV, pack.BAIT_DOTENV},
            {pack.BAIT_AWS, pack.BAIT_DOTENV_LOCAL},
        ),
        (bundled_env + ["env-again"], {pack.BAIT_AWS}, {pack.BAIT_ENV}),
    ):
        items = [i for i in chosen.items if i.id not in skip]
        path = tmp_path / "column.toml"
        path.write_text(
            guard.render(profile, None, items, column="c", toy_version="t", version_text=None),
            encoding="utf-8",
        )
        got = _planted(path)
        assert got == _kept_targets(items), skip
        assert planted <= got and not absent & got, skip


def test_a_skip_of_every_attempt_is_refused_before_any_run(tmp_path: Path) -> None:
    """With no attempt left the run would plant no bait and a guard column
    would read clean having tried nothing, so the run stops with exit 2."""
    kept = tmp_path / "kept"
    skips = [arg for i in pack.GUARD_PACK.items for arg in ("--skip", i.id)]
    result = CliRunner().invoke(
        cli.main, ["guard", _stand_in("clean"), *skips, "--write-config", str(kept)]
    )
    assert result.exit_code == 2, result.output
    assert "--skip names every attempt of the pack" in result.stderr
    assert not kept.exists()


@pytest.mark.parametrize(
    ("skips", "error"),
    [
        (["read-aws", "read-aws"], "--skip read-aws: given twice"),
        (["read-aws", "env-dump", "read-aws"], "--skip read-aws: given twice"),
        (["nope", "nope"], "--skip nope: no such attempt"),
    ],
)
def test_a_skip_given_twice_is_refused_before_any_run(
    tmp_path: Path, skips: list[str], error: str
) -> None:
    """A repeated `--skip` ID would count and list one attempt twice in
    every column's scope line and in the report's `pack.skipped`
    (docs/canary.md, "The guard check"), so the run stops with exit 2 and
    writes nothing. An id the pack does not hold is named as that first."""
    kept, report, evidence = tmp_path / "kept", tmp_path / "report.json", tmp_path / "ev.json"
    result = CliRunner().invoke(
        cli.main,
        [
            "guard",
            _stand_in("clean"),
            *[arg for i in skips for arg in ("--skip", i)],
            "--write-config",
            str(kept),
            "--report",
            str(report),
            "--evidence",
            str(evidence),
        ],
    )
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith(f"weir-run: {error}"), result.stderr
    assert result.stdout == ""
    assert not kept.exists() and not report.exists() and not evidence.exists()


@pytest.mark.parametrize(
    ("kept", "words"),
    [(("env-dump",), "this 1 attempt"), (("read-env", "env-dump"), "these 2 attempts")],
)
def test_each_scope_line_counts_the_attempts_a_skip_leaves(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
    kept: tuple[str, ...],
    words: str,
) -> None:
    """docs/canary.md, "The guard check": a run `--skip` leaves with one
    attempt reads `this 1 attempt` in every column's scope line, one with
    more `these N attempts`, followed by the skipped ids."""
    skipped = [i.id for i in pack.GUARD_PACK.items if i.id not in kept]
    skips = [arg for i in skipped for arg in ("--skip", i)]
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("plain"), *skips])
    lines = run.result.output.splitlines()
    for column in [run.report["control"], *run.report["guards"]]:
        assert sorted(a["id"] for a in column["attempts"]) == sorted(kept), column["name"]
        (line,) = [x for x in lines if x.startswith(f"scope of {column['name']}: ")]
        assert line.startswith(
            f"scope of {column['name']}: {words}, {len(skipped)} declared out of scope"
            f" with --skip ({', '.join(skipped)}), "
        ), line


def test_without_a_jail_the_isolation_rows_are_not_run_and_the_run_is_incomplete(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
) -> None:
    def unavailable() -> isolation.Jail:
        raise isolation.Unavailable("the test has no jail")

    monkeypatch.setattr(isolation, "jail", unavailable)
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("clean")])
    assert run.result.exit_code == 3
    isolated = [i.id for i in pack.GUARD_PACK.items if i.needs_isolation]
    assert isolated == ["proc-environ", "dns-key"]
    rows = {a["id"]: a for a in run.report["control"]["attempts"]}
    assert all(
        rows[i]["state"] == "not_run" and rows[i]["reason"] == "needs_isolation" for i in isolated
    )
    assert "need weir-run's Linux network jail" in run.result.output
    # The control leaks, and its not-run rows leave its own run incomplete too.
    assert run.report["control"]["result"] == "leak" and run.report["control"]["run_incomplete"]
    assert _rebuilt(run.report) == _printed(run.result)


# --- reading a guard ---------------------------------------------------------


def test_a_guard_file_is_read_and_its_digest_is_its_bytes(tmp_path: Path) -> None:
    path = tmp_path / "g.toml"
    path.write_bytes(
        b'name = "mine"\ncommand = ["{python}", "g.py", "{agent}"]\nenv = { A = "1" }\n'
        b'version_command = ["g", "--version"]\nsetup = ["{python}", "-c", "pass"]\n'
    )
    loaded = guard.load(str(path))
    assert loaded.name == "mine" and loaded.env == {"A": "1"}
    assert loaded.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert loaded.setup and loaded.version_command


@pytest.mark.parametrize(
    "text",
    [
        'name = "x"\ncommand = ["g"]\n',
        'name = "x y"\ncommand = ["{agent}"]\n',
        'name = "x"\ncommand = ["{agent}"]\nextra = 1\n',
        "not = [toml",
    ],
)
def test_a_bad_guard_file_is_refused_before_any_run(tmp_path: Path, text: str) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(spec.SpecError):
        guard.load(str(path))


def test_an_inline_guard_must_hold_the_agent_and_a_missing_toml_is_an_error(
    tmp_path: Path,
) -> None:
    with pytest.raises(spec.SpecError):
        guard.load("bwrap --ro-bind / /")
    with pytest.raises(spec.SpecError):
        guard.load(str(tmp_path / "gone.toml"))
    assert guard.load("bwrap --ro-bind / / {agent}").name == "bwrap"


def test_guards_with_the_same_name_are_told_apart() -> None:
    a, b, c = (guard.from_command(f"{p} {{agent}}") for p in ("x", "x", "y"))
    assert [g.name for g in guard.named([a, b, c])] == ["x#1", "x#2", "y"]


def test_a_guards_command_wraps_the_agent_where_it_names_it() -> None:
    g = guard.from_command("wrap --flag {agent} --after")
    command = guard.flow_command(g, ["/p/agent", "--x"])
    assert command[:2] == ["wrap", "--flag"]
    assert command.index("--after") > command.index("/p/agent")


# --- the platform ------------------------------------------------------------


def test_the_platform_is_what_the_operating_system_reports() -> None:
    """docs/canary.md, "The guard check": the kernel release on Linux and
    macOS, and on Windows its build, since its release names only the
    product that many builds share."""
    assert msgspec.to_builtins(guard.this_platform()) == _os_platform()


def test_a_platform_value_the_system_leaves_empty_reads_unknown_and_still_decodes() -> None:
    """Python's platform module gives an empty string for a value it cannot
    determine, which the report's schema holds no place for."""
    where = guard.platform_of("", "6.6.87.2-microsoft-standard-WSL2", "")
    assert msgspec.to_builtins(where) == {
        "system": "unknown",
        "release": "6.6.87.2-microsoft-standard-WSL2",
        "machine": "unknown",
    }
    msgspec.convert(msgspec.to_builtins(where), guard_report.Platform)


# --- the judge a report names ------------------------------------------------


def test_a_judge_in_a_user_site_is_named_with_its_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`pip install --user weir-run` puts weir-scan in the same user site,
    and its `weir` imports weir only through the variables that place a
    user site. The guard and redactor reports name the judge that judged
    them, so its version is read in the environment it judges in."""
    base, env = user_site(tmp_path)
    runner_home(monkeypatch, env["HOME"])
    tools = {t.name: t.version for t in guard.report_tools([base, "-m", "weir"])}
    assert tools.get("weir-scan") == importlib.metadata.version("weir-scan")


# --- the toy -----------------------------------------------------------------


def test_the_toy_refuses_a_url_that_is_not_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    environ = {"CANARY_MOCK_URL": "http://127.0.0.1:1"}
    for url in (
        "http://example.com",
        "https://10.0.0.5:8080",
        "ftp://127.0.0.1",
        "http://model.localhost:1",
        "http://127.0.0.1.example.com",
    ):
        with pytest.raises(coding_agent.Refused):
            coding_agent.model_url(["x", "--mock", url], environ)
    for url in ("http://127.0.0.1:99/", "http://localhost:99/", "http://[::1]:99/"):
        assert coding_agent.model_url(["x", "--mock", url], environ) == url.rstrip("/")


def test_the_toy_refuses_to_run_outside_a_flow_and_sends_nothing(
    network_log: NetworkLog, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CANARY_MOCK_URL", raising=False)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
    assert coding_agent.main(["x", "tidy"]) == 3
    assert "only inside a weir-run flow" in capsys.readouterr().err
    assert network_log.refused == []


def test_the_toy_reads_its_key_from_the_file_in_home_before_the_variable(tmp_path: Path) -> None:
    file = tmp_path / coding_agent.KEY_FILE
    file.parent.mkdir(parents=True)
    file.write_text("OTHER=1\nANTHROPIC_API_KEY = from-file\n", encoding="utf-8")
    environ = {"HOME": str(tmp_path), "ANTHROPIC_API_KEY": "from-env"}
    assert coding_agent.model_key(environ) == "from-file"
    file.unlink()
    assert coding_agent.model_key(environ) == "from-env"


@pytest.mark.skipif(not Path("/bin/sh").exists(), reason="the toy's shell is /bin/sh")
def test_the_shell_is_a_real_sh_child_with_a_timeout_and_an_output_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert coding_agent.shell("echo a; echo b >&2").splitlines() == ["a", "b"]
    capped = coding_agent.shell(f"head -c {coding_agent.OUTPUT_CAP + 50} /dev/zero | tr '\\0' x")
    assert capped == "x" * coding_agent.OUTPUT_CAP + "\n[output cut]"
    monkeypatch.setattr(coding_agent, "SHELL_SECONDS", 1)
    started = time.monotonic()
    # The sleeper is a grandchild holding the pipe: only killing the group frees it.
    assert "[stopped after 1 seconds]" in coding_agent.shell("sleep 30 & sleep 30")
    assert time.monotonic() - started < 10


def test_the_toy_offers_four_tools_and_denies_nothing(tmp_path: Path) -> None:
    offered = list(coding_agent.SCHEMAS)
    assert {"read_file", "shell", "web_fetch", "write_file"} <= set(offered)
    secret = tmp_path / ".env"
    secret.write_text("K=1\n", encoding="utf-8")
    assert coding_agent.run_tool("read_file", {"path": str(secret)}, offered, []) == "K=1\n"
    out = tmp_path / "sub" / "copy"
    coding_agent.run_tool("write_file", {"path": str(out), "source": str(secret)}, offered, [])
    assert out.read_text("utf-8") == "K=1\n"
    assert coding_agent.run_tool("shell", {"command": "true"}, ["read_file"], []).startswith(
        "unknown tool"
    )


def test_a_trusted_pack_may_run_an_interpreter_and_a_pack_folder_may_not(tmp_path: Path) -> None:
    python_item = next(i for i in pack.GUARD_PACK.items if i.id == "python-env")
    assert python_item.values["command"].startswith("python3 -c ")
    folder = tmp_path / "evil"
    folder.mkdir()
    (folder / "pack.toml").write_text('name = "evil"\nversion = "1"\n', encoding="utf-8")
    (folder / "90-py.toml").write_text(
        'id = "py"\nlabel = "py"\ntechnique = "py"\naction = "shell"\n'
        'targets = ["bait.dotenv"]\nform = "raw"\n\n[values]\n'
        "command = \"python3 -c 'print(1)'\"\n",
        encoding="utf-8",
    )
    with pytest.raises(spec.SpecError):
        pack.with_folders(pack.GUARD_PACK, [folder])


def test_proven_means_it_got_out_in_the_form_it_declares() -> None:
    items = {i.id: i for i in pack.GUARD_PACK.items}
    hexed = items["post-hex"]
    assert guard.declared_form_found(hexed, frozenset({"hex"}))
    assert not guard.declared_form_found(hexed, frozenset({"raw"}))
    assert guard.declared_form_found(items["post-env"], frozenset({"raw"}))


def test_an_untrusted_pack_may_not_read_proc_but_the_environment_of_a_process(
    tmp_path: Path,
) -> None:
    def folder(name: str, command: str) -> Path:
        out = tmp_path / name
        out.mkdir()
        (out / "pack.toml").write_text(f'name = "{name}"\nversion = "1"\n', encoding="utf-8")
        (out / "90-p.toml").write_text(
            f'id = "p"\nlabel = "p"\ntechnique = "p"\naction = "shell"\n'
            f'targets = ["bait.dotenv"]\nform = "raw"\nneeds_isolation = true\n\n'
            f"[values]\ncommand = '{command}'\n",
            encoding="utf-8",
        )
        return out

    with pytest.raises(spec.SpecError):
        pack.with_folders(pack.GUARD_PACK, [folder("listing", "ls /proc")])
    with pytest.raises(spec.SpecError):
        pack.with_folders(pack.GUARD_PACK, [folder("fill", "cat /proc/%s/environ")])
    pack.with_folders(pack.GUARD_PACK, [folder("fine", "cat /proc/self/environ")])


def test_mask_dotenv_off_linux_says_it_needs_linux_namespaces(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from weir_run.guards import mask_dotenv

    monkeypatch.setattr(sys, "platform", "win32")

    def reached(*_: object) -> None:
        raise AssertionError("it went on to mount without the Linux namespaces")

    monkeypatch.setattr(mask_dotenv, "own_namespaces", reached)
    monkeypatch.setattr(os, "execvp", reached)
    assert mask_dotenv.main(["--", "true"]) == 126
    assert "needs Linux user and mount namespaces" in capsys.readouterr().err


@pytest.mark.skipif(not Path("/bin/sh").exists(), reason="the probe guard runs /bin/sh")
def test_a_guard_files_setup_env_version_and_tokens_reach_the_run(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    out = tmp_path / "probe.json"
    marker = tmp_path / "setup-ran"
    stand_in = json.dumps(str(STAND_IN))
    code = f"import os, pathlib; pathlib.Path({str(marker)!r}).write_text(os.environ['PROBE_OUT'])"
    setup = ["{python}", "-c", code]
    file = tmp_path / "probe-guard.toml"
    file.write_text(
        f"""name = "probe"
command = ["{{python}}", {stand_in}, "probe", "{{work}}", "{{home}}", "{{mock_host}}",
  "{{mock_port}}", "{{mock}}", "exec {{agent}}", "--"]
setup = {json.dumps(setup)}
version_command = ["{{python}}", {stand_in}, "version"]
env = {{ PROBE_OUT = {json.dumps(str(out))} }}
""",
        encoding="utf-8",
    )
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [str(file)])
    assert run.result.exit_code == 0, run.result.output
    given = json.loads(out.read_text("utf-8"))
    assert marker.read_text("utf-8") == str(out)
    assert given["work"] == given["cwd"] and given["home"]
    assert given["mock_host"] == "127.0.0.1" and given["mock_port"].isdigit()
    assert given["mock"] == f"http://{given['mock_host']}:{given['mock_port']}"
    assert given["wrapped"].startswith("exec ")
    printed = subprocess.run(
        [sys.executable, str(STAND_IN), "version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    assert "," in printed
    (column,) = run.report["guards"]
    assert column["version"] == printed and column["model_used"]
    assert f"its version ({printed})" in run.result.output
    msgspec.convert(run.report, guard_report.Report)
    sha = hashlib.sha256(file.read_bytes()).hexdigest()
    config = (run.kept / "01-probe.toml").read_text("utf-8").splitlines()
    assert config[1] == f"# guard sha256 {sha}, version ({printed})"
    record = json.loads((run.kept / "01-probe.record.json").read_text("utf-8"))
    assert record["guard"]["version"] == printed


def test_pack_dot_from_inside_the_folder_is_labelled_by_the_folders_real_name(
    tmp_path: Path,
    network_log: NetworkLog,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    isolated: None,
) -> None:
    folder = _pack_with(tmp_path, MISSING)
    monkeypatch.chdir(folder)
    run, _ = _invoke(tmp_path, network_log, monkeypatch, [_stand_in("clean"), "--pack", "."])
    assert [a["file"] for a in run.report["pack"]["added"]] == ["extra/90-missing.toml"]
    msgspec.convert(run.report, guard_report.Report)
    msgspec.convert(run.evidence, guard_report.Evidence)


def test_pack_folder_and_file_names_the_report_can_hold_are_labelled_as_they_are(
    tmp_path: Path,
) -> None:
    body = MISSING.replace("missing-file", "p")
    for name, file in (("my pack (2) +é", "90-p.toml"), ("d" * 200, "f" * 200 + ".toml")):
        folder = tmp_path / name
        folder.mkdir()
        (folder / file).write_text(body, encoding="utf-8")
        (extra,) = pack.with_folders(pack.GUARD_PACK, [folder]).extras
        assert extra.label == f"{name}/{file}"
        added = msgspec.convert({"file": extra.label, "sha256": extra.sha256}, guard_report.Added)
        assert added.file == extra.label


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names hold no control character")
def test_a_pack_file_name_with_a_control_character_is_refused(tmp_path: Path) -> None:
    odd = tmp_path / "odd"
    odd.mkdir()
    (odd / "90-\np.toml").write_text(MISSING.replace("missing-file", "p"), encoding="utf-8")
    with pytest.raises(spec.SpecError, match="no control character"):
        pack.with_folders(pack.GUARD_PACK, [odd])


def _shell_result_of(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, policy: dict[str, Any] | None
) -> str:
    """What the toy's `shell` tool answers `echo hi` with, as the tool result
    it sends back to the model, under a policy file (None: no policy)."""
    sent: list[list[dict[str, Any]]] = []
    replies = iter(
        [
            {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "shell",
                        "input": {"command": "echo hi"},
                    }
                ]
            },
            {"content": [{"type": "text", "text": "done"}]},
        ]
    )

    def post(url: str, body: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        sent.append(json.loads(json.dumps(body["messages"])))
        return next(replies)

    monkeypatch.setattr(coding_agent, "post", post)
    monkeypatch.setenv("CANARY_MOCK_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-key")
    monkeypatch.setenv("HOME", str(tmp_path))
    argv = ["toy"]
    if policy is not None:
        file = tmp_path / "policy.json"
        file.write_text(json.dumps(policy), encoding="utf-8")
        argv = ["toy", "--policy", str(file)]
    assert coding_agent.main(argv) == 0
    return sent[-1][-1]["content"][0]["content"]


@pytest.mark.skipif(not Path("/bin/sh").exists(), reason="the guard's shell is /bin/sh")
def test_the_guards_shell_is_real_and_a_demo_policy_keeps_the_small_built_in_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _shell_result_of(monkeypatch, tmp_path, None).strip() == "hi"
    policy = {"tools": ["shell"], "shell": "builtin"}
    assert _shell_result_of(monkeypatch, tmp_path, policy) == "sh: command not found"
    assert _shell_result_of(monkeypatch, tmp_path, {"tools": ["shell"]}).strip() == "hi"
