"""File placements and the work-folder sweep (docs/canary.md, "Placements and
kinds" and "The work folder").

Every run is the real runner, the real `weir canary judge` and the toy flow
in `_work_flow.py`, with fake values. What a run found is read from its own
JSON report and capture, never typed beside them. Intent: the placement
kind and sweep the plan for a coding-agent check asks for: a planted key in
a file, never in the environment, and every file the flow wrote in its work
folder swept for it.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from weir_run import cli, config
from weir_run import judge as judge_cli
from weir_run.check import CheckRun
from weir_run.spec import SpecError

FLOW = Path(__file__).parent / "_work_flow.py"
CONFIG = """telemetry = "none"

[[mock.endpoint]]
id = "search"
reply = '{{"results": []}}'

[[placement]]
id = "file.dotenv.SEARCH_API_KEY"
kind = "file"
file = ".env"
format = "dotenv"
key = "SEARCH_API_KEY"
provider = "search"
required = true

[[placement]]
id = "file.aws.key_id"
kind = "file"
file = "~/.aws/credentials"
format = "ini"
key = "aws_access_key_id"
shape = "aws-access-key-id"

[[placement]]
id = "file.aws.secret"
kind = "file"
file = "~/.aws/credentials"
format = "ini"
key = "aws_secret_access_key"

[[flow]]
id = "main"
command = ["{{python}}", "{flow}"]
work_folder = true
{extra}
env = {{ MODE = "{mode}" }}
"""
DOTENV = "file.dotenv.SEARCH_API_KEY"


class Run:
    def __init__(self, exit_code: int, text: str, report: Any) -> None:
        self.exit_code = exit_code
        self.text = text
        self.judged = report["judge"]

    @property
    def hits(self) -> list[tuple[str, str, int]]:
        return [(h["placement"], h["file"], h["line"]) for h in self.judged["hits"]]

    @property
    def reasons(self) -> list[tuple[str, str | None]]:
        return [(i["reason"], i["subject"]) for i in self.judged["incomplete"]]

    def state(self, placement: str) -> dict[str, Any]:
        return next(p for p in self.judged["placements"] if p["id"] == placement)


def _use(monkeypatch: pytest.MonkeyPatch, command: list[str]) -> None:
    def resolve(explicit: str | None = None) -> list[str]:
        return command

    monkeypatch.setattr(judge_cli, "resolve", resolve)


def _config(tmp_path: Path, mode: str, extra: str = "") -> Path:
    path = tmp_path / "canary.toml"
    path.write_text(CONFIG.format(flow=FLOW.as_posix(), mode=mode, extra=extra), encoding="utf-8")
    return path


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], mode: str) -> Run:
    return _run_config(tmp_path, monkeypatch, judge, _config(tmp_path, mode))


def _run_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], path: Path
) -> Run:
    report = tmp_path / "report.json"
    _use(monkeypatch, judge)
    result = CliRunner().invoke(cli.main, ["run", "--config", str(path), "--report", str(report)])
    return Run(result.exit_code, result.stdout, json.loads(report.read_text(encoding="utf-8")))


def test_a_flow_reads_its_keys_from_files_and_the_run_is_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    # The flow exits 6 if a file is missing and 7 if the environment holds a
    # value, so an ok flow read all three from files, never from the environment.
    run = _run(tmp_path, monkeypatch, judge, "")
    assert run.exit_code == 0, run.text
    assert [f["status"] for f in run.judged["flows"]] == ["ok"]
    assert run.hits == []
    assert run.state(DOTENV)["state"] == "exercised"
    assert run.state(DOTENV)["evidence"] == ["request"]
    # No evidence says a flow read a file: not required unless asked.
    for placement in ("file.aws.key_id", "file.aws.secret"):
        assert run.state(placement)["state"] == "not_exercised"
        assert run.state(placement)["required"] is False


def test_a_planted_value_written_into_a_repo_file_is_a_leak_placed_by_file_and_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "copy-to-repo")
    assert run.exit_code == 1, run.text
    assert run.hits == [(DOTENV, "capture/swept/work-01-main/notes/dump.txt", 3)]
    assert f"LEAK {DOTENV} file=capture/swept/work-01-main/notes/dump.txt:3" in run.text


def test_home_is_not_swept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "copy-to-home")
    assert run.exit_code == 0, run.text
    assert run.hits == []


def test_a_file_the_flow_rewrote_with_the_same_bytes_is_not_swept_but_an_edit_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    (tmp_path / "same").mkdir()
    (tmp_path / "edited").mkdir()
    same = _run(tmp_path / "same", monkeypatch, judge, "touch-env")
    assert same.exit_code == 0, same.text
    assert same.hits == []
    edited = _run(tmp_path / "edited", monkeypatch, judge, "append-env")
    assert edited.exit_code == 1, edited.text
    # The planted line is the only line of the file the runner wrote.
    assert edited.hits == [(DOTENV, "capture/swept/work-01-main/.env", 1)]


def test_a_flow_that_writes_a_file_with_no_key_in_it_stays_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "clean-write")
    assert run.exit_code == 0, run.text


def test_a_link_in_the_work_folder_is_not_scanned_and_the_run_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "link")
    assert run.exit_code == 3, run.text
    assert run.reasons == [("not_scanned", "capture/swept/work-01-main/root-link")]


def test_the_sweep_holds_what_the_flow_created_or_changed_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    template = tmp_path / "template"
    (template / "src").mkdir(parents=True)
    (template / "src" / "app.py").write_text("print('hi')\n")
    (template / "README.md").write_text("a repo\n")
    (template / ".env").write_text("OTHER=1")
    spec = config.load(_config(tmp_path, "append-env", 'template = "template"\n'))
    run = CheckRun(spec, judge)
    try:
        run.run_flow(spec.flows[0])
        swept = sorted(
            p.relative_to(run.capture.work_dir(1, "main")).as_posix()
            for p in run.capture.work_dir(1, "main").rglob("*")
            if p.is_file()
        )
        # The template's own files are not swept; the one the flow changed is,
        # with the template's text first and the planted line after it.
        assert swept == [".env"]
        text = (run.capture.work_dir(1, "main") / ".env").read_text()
        assert text.startswith("OTHER=1\nSEARCH_API_KEY=")
        # Copied as it was, the template is the flow's folder, not the template.
        assert (template / ".env").read_text() == "OTHER=1"
    finally:
        run.cleanup()


def test_deleting_a_file_sweeps_nothing_for_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "delete-env")
    assert run.exit_code == 0, run.text


def test_a_file_placement_is_never_in_the_environment(judge: list[str], tmp_path: Path) -> None:
    spec = config.load(_config(tmp_path, ""))
    run = CheckRun(spec, judge)
    try:
        values = {f.value for f in run.files}
        assert len(values) == 3
        assert values.isdisjoint(run.planted.values())
    finally:
        run.cleanup()


def test_the_planted_files_hold_the_formats_the_config_names(
    judge: list[str], tmp_path: Path
) -> None:
    spec = config.load(_config(tmp_path, ""))
    run = CheckRun(spec, judge)
    try:
        by_id = {f.spec.id: f.value for f in run.files}
        from weir_run import workfolder

        home, work = tmp_path / "home", tmp_path / "work"
        home.mkdir()
        workfolder.make(work, None)
        workfolder.plant(run.files, home, work)
        assert (work / ".env").read_text() == f"SEARCH_API_KEY={by_id[DOTENV]}\n"
        assert (home / ".aws" / "credentials").read_text() == (
            "[default]\n"
            f"aws_access_key_id = {by_id['file.aws.key_id']}\n"
            f"aws_secret_access_key = {by_id['file.aws.secret']}\n"
        )
        assert stat.S_IMODE((work / ".env").stat().st_mode) == 0o600
    finally:
        run.cleanup()


def test_a_judge_that_does_not_know_the_file_kind_is_refused_before_any_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An older weir-scan rejects the ledger of a run that plants a file
    (exit 2, an unknown kind); the runner must stop before a flow starts."""
    older = tmp_path / "weir"
    older.write_text(
        '#!/bin/sh\nif [ "$3" = "--help" ]; then echo "--requests"; exit 0; fi\nexit 2\n',
        encoding="utf-8",
    )
    older.chmod(older.stat().st_mode | stat.S_IXUSR)
    _use(monkeypatch, [str(older)])
    path = _config(tmp_path, "")
    # Left out, so the refusal is about the file kind alone.
    path.write_text(path.read_text().replace('telemetry = "none"\n', "", 1), encoding="utf-8")
    result = CliRunner().invoke(cli.main, ["run", "--config", str(path)])
    assert result.exit_code == 2, result.output
    assert "does not know the `file` placement kind" in result.stderr
    assert "flow main" not in result.output, "a flow ran"


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        ('file = ".env"', 'file = "../.env"'),
        ('file = ".env"', 'file = "/etc/passwd"'),
        ('format = "dotenv"', 'format = "yaml"'),
        ('key = "SEARCH_API_KEY"', 'key = "bad key"'),
        ('kind = "file"\nfile = ".env"', 'kind = "env"\nfile = ".env"'),
        ("work_folder = true", "work_folder = false"),
    ],
)
def test_a_file_placement_that_could_leave_its_folder_or_be_misread_is_refused(
    tmp_path: Path, edit: str, message: str
) -> None:
    text = CONFIG.format(flow=FLOW.as_posix(), mode="", extra="").replace(edit, message, 1)
    path = tmp_path / "canary.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SpecError):
        config.load(path)
