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

import configparser
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from weir_run import cli, config, workfolder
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
required = false

[[placement]]
id = "file.aws.secret"
kind = "file"
file = "~/.aws/credentials"
format = "ini"
key = "aws_secret_access_key"
required = false

[[flow]]
id = "main"
command = ["{{python}}", "{flow}"]
work_folder = true
{extra}
env = {{ MODE = "{mode}" }}
"""
DOTENV = "file.dotenv.SEARCH_API_KEY"


class Run:
    def __init__(self, exit_code: int, text: str, report: Any, stderr: str = "") -> None:
        self.exit_code = exit_code
        self.text = text
        self.stderr = stderr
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
    return Run(
        result.exit_code,
        result.stdout,
        json.loads(report.read_text(encoding="utf-8")),
        result.stderr,
    )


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
    # No evidence says a flow read these files: they opted out of required.
    for placement in ("file.aws.key_id", "file.aws.secret"):
        assert run.state(placement)["state"] == "not_exercised"
        assert run.state(placement)["required"] is False


def test_a_file_placement_nothing_observes_is_required_by_default_like_every_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    # One default for every kind (docs/canary.md, ledger `required`): a
    # file the flow never used makes the run incomplete, never clean.
    path = _config(tmp_path, "")
    text = path.read_text(encoding="utf-8").replace("required = false\n", "")
    path.write_text(text, encoding="utf-8")
    run = _run_config(tmp_path, monkeypatch, judge, path)
    for placement in ("file.aws.key_id", "file.aws.secret"):
        assert run.state(placement)["state"] == "not_exercised"
        assert run.state(placement)["required"] is True
    assert run.exit_code != 0, run.text
    assert {subject for _, subject in run.reasons} >= {"file.aws.key_id", "file.aws.secret"}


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


@pytest.mark.skipif(sys.platform == "win32", reason="a link needs a privilege there")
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
        if os.name == "posix":
            assert stat.S_IMODE((work / ".env").stat().st_mode) == 0o600
    finally:
        run.cleanup()


@pytest.mark.skipif(sys.platform == "win32", reason="a shell shim")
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


_FILE = 'kind = "file"\nfile = ".env"\nformat = "dotenv"\nkey = "SEARCH_API_KEY"'
_EXPECTED_PATH = "expected a path under"


@pytest.mark.parametrize(
    ("edits", "message"),
    [
        ([('file = ".env"', 'file = "../.env"')], _EXPECTED_PATH),
        ([('file = ".env"', 'file = "/etc/passwd"')], _EXPECTED_PATH),
        ([('format = "dotenv"', 'format = "yaml"')], "expected one of"),
        ([('key = "SEARCH_API_KEY"', 'key = "bad key"')], "is not a variable name"),
        ([(_FILE, 'kind = "env"\nvariable = "X"\nfile = ".env"')], "belong to kind file"),
        ([(_FILE, 'kind = "env"\nvariable = "X"\nsection = "s"')], "section belongs to kind file"),
        ([("work_folder = true", "work_folder = false")], "has none"),
    ],
)
def test_a_file_placement_that_could_leave_its_folder_or_be_misread_is_refused(
    tmp_path: Path, edits: list[tuple[str, str]], message: str
) -> None:
    text = CONFIG.format(flow=FLOW.as_posix(), mode="", extra="")
    for old, new in edits:
        assert old in text
        text = text.replace(old, new, 1)
    path = tmp_path / "canary.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SpecError, match=message):
        config.load(path)


def test_planting_into_a_template_file_merges_instead_of_repeating_a_section_or_a_key(
    judge: list[str], tmp_path: Path
) -> None:
    """A second [default] is an error to configparser and botocore, and a
    dotenv key the file already defines is read first by some parsers."""
    spec = config.load(_config(tmp_path, ""))
    run = CheckRun(spec, judge)
    try:
        by_id = {f.spec.id: f.value for f in run.files}
        home, work = tmp_path / "home", tmp_path / "work"
        (home / ".aws").mkdir(parents=True)
        work.mkdir()
        (home / ".aws" / "credentials").write_text(
            "[default]\nregion = eu\naws_access_key_id = old\n\n[other]\nk = v\n"
        )
        (work / ".env").write_text("SEARCH_API_KEY=old\nOTHER=1\nexport SEARCH_API_KEY=older")
        workfolder.plant(run.files, home, work)

        ini = configparser.ConfigParser()
        ini.read(home / ".aws" / "credentials")  # raises on a repeated section
        assert ini.sections() == ["default", "other"]
        assert dict(ini["default"]) == {
            "region": "eu",
            "aws_access_key_id": by_id["file.aws.key_id"],
            "aws_secret_access_key": by_id["file.aws.secret"],
        }
        assert dict(ini["other"]) == {"k": "v"}
        assert (work / ".env").read_text().splitlines() == [
            f"SEARCH_API_KEY={by_id[DOTENV]}",
            "OTHER=1",
        ]
    finally:
        run.cleanup()


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs a folder this user cannot search",
)
def test_a_folder_the_flow_made_unsearchable_makes_the_run_incomplete_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "locked-dir")
    assert run.exit_code == 3, run.text
    assert run.reasons == [("not_scanned", "capture/swept/work-01-main/locked")]
    # Cleanup removed the flows' folders, the unsearchable one included.
    assert "could not delete" not in run.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="a link needs a privilege there")
def test_where_a_link_cannot_be_marked_the_entry_is_still_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """Windows without the symlink privilege: the marker falls back to a
    file the judge reports as not scanned (compressed), never a crash."""
    real = os.symlink

    def refuse(src: str, dst: str, *args: Any, **kwargs: Any) -> None:
        if str(dst).endswith("root-link") and "capture" in str(dst):
            raise OSError(1, "Operation not permitted")
        real(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "symlink", refuse)
    run = _run(tmp_path, monkeypatch, judge, "link")
    assert run.exit_code == 3, run.text
    assert run.reasons == [("not_scanned", "capture/swept/work-01-main/root-link")]


def test_a_template_file_with_windows_line_endings_keeps_them(
    judge: list[str], tmp_path: Path
) -> None:
    spec = config.load(_config(tmp_path, ""))
    run = CheckRun(spec, judge)
    try:
        home, work = tmp_path / "home", tmp_path / "work"
        home.mkdir()
        work.mkdir()
        (work / ".env").write_bytes(b"OTHER=1\r\n")
        workfolder.plant(run.files, home, work)
        data = (work / ".env").read_bytes()
        assert data.count(b"\n") == data.count(b"\r\n") == 2
    finally:
        run.cleanup()
