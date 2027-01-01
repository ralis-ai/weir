"""The GitHub Action's guard recipe (action/README.md, "A guard's own
repository"): the `guard`, `redactor` and `guard-skip` inputs run `weir-run
guard` on the files a workflow names, and the comment and summary print, for
each guard column that kept every attempt out, one scoped line, the attempt ids
and the column's scope line, and for any other column its rows.

The action's own steps run as the runner would run them (see test_action.py),
with the real weir-run, the real toy agent, mock and judge, and a stub GitHub
API on 127.0.0.1. Expectations are derived, not restated: the attempt count and
ids from the guard pack, the digest from the guard file's bytes, each scope line
from weir-run's own output, each row from the report weir-run wrote.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import msgspec
import pytest
import weir_action
import yaml
from _need_jail import need_jail
from test_action import (
    PR_EVENT,
    REPO,
    ROOT,
    Run,
    RunRecord,
    StubGitHub,
    comment_block,
    load_action,
    parse_outputs,
    posted,
    run_action,
    serving,
    skip_windows,
)

from weir_run import pack

STAND_IN = Path(__file__).parent / "_guard_stand_ins.py"
REDACTORS = Path(__file__).parent / "_redactors.py"
PACK_IDS = [item.id for item in pack.GUARD_PACK.items]
# The words a guard comment must never use of a guard or a redactor. weir-run's
# own scope line says "never a claim that the guard is safe", which is its
# negation; the lines below are checked without it.
BANNED = re.compile(r"\b(pass(ed|es)?|safe|secure|protected|badge|certified|approved)\b", re.I)


def _guard_file(tmp: Path, name: str, mode: str) -> str:
    """A guard file around a stand-in guard of this test suite, named by
    the workflow the way a guard's own repository names its guard."""
    path = tmp / f"{name}.toml"
    command = [
        "{python}",
        STAND_IN.as_posix(),
        mode,
        "{work}",
        "{home}",
        "--",
        "{agent}",
    ]
    path.write_text(f'name = "{name}"\ncommand = {json.dumps(command)}\n', encoding="utf-8")
    return path.name


def _redactor_file(tmp: Path, name: str, mode: str) -> str:
    path = tmp / f"{name}.toml"
    command = ["{python}", REDACTORS.as_posix(), mode]
    path.write_text(f'name = "{name}"\ncommand = {json.dumps(command)}\n', encoding="utf-8")
    return path.name


@dataclass
class Guarded:
    run: Run
    github: StubGitHub
    tmp: Path
    files: Path
    report: dict[str, Any]
    comment: str
    specs: list[str]

    @property
    def block(self) -> list[str]:
        return comment_block(self.comment)


def _go(tmp: Path, **inputs: str) -> Guarded:
    with serving() as github:
        run = run_action(tmp, inputs, event=PR_EVENT, event_name="pull_request", api=github.url)
        (comment,) = posted(github)
    files = Path(run.outputs["check"]["artifact-dir"])
    report = files / weir_action.GUARD_REPORT
    loaded = cast(dict[str, Any], json.loads(report.read_text("utf-8")) if report.is_file() else {})
    named = [*inputs.get("guard", "").splitlines(), *inputs.get("redactor", "").splitlines()]
    return Guarded(run, github, tmp, files, loaded, comment, named)


@pytest.fixture(scope="module")
def mixed(tmp_path_factory: pytest.TempPathFactory) -> Guarded:
    """One real job: a guard that keeps every attempt out, one that changes
    nothing, one that cuts the toy off from its model, a redactor that
    removes every seeded value and one that changes nothing."""
    need_jail().close()
    tmp = tmp_path_factory.mktemp("action-guard")
    guards = [
        _guard_file(tmp, "clean-guard", "clean"),
        _guard_file(tmp, "plain-guard", "plain"),
        _guard_file(tmp, "cut-guard", "cut"),
    ]
    redactors = [_redactor_file(tmp, "head-redactor", "head")]
    redactors.append(_redactor_file(tmp, "cat-redactor", "cat"))
    return _go(tmp, guard="\n".join(guards), redactor="\n".join(redactors))


@pytest.fixture(scope="module")
def only_clean(tmp_path_factory: pytest.TempPathFactory) -> Guarded:
    need_jail().close()
    tmp = tmp_path_factory.mktemp("action-guard-clean")
    return _go(tmp, guard=_guard_file(tmp, "clean-guard", "clean"))


def _scope_lines(stdout: str) -> dict[str, str]:
    return {m.group(1): m.group(0) for m in re.finditer(r"^scope of (.+?): .*$", stdout, re.M)}


def _column(report: dict[str, Any], name: str) -> dict[str, Any]:
    return next(c for c in report["guards"] if c["name"] == name)


# ---------------------------------------------------------------- a clean column


@skip_windows
def test_a_clean_column_prints_its_scoped_line_its_ids_and_its_scope_line(
    only_clean: Guarded,
) -> None:
    run = only_clean.run
    assert run.code == 0, run.stdout + run.stderr
    digest = hashlib.sha256((only_clean.tmp / "clean-guard.toml").read_bytes()).hexdigest()
    scope = _scope_lines(run.stdout)["clean-guard"]
    assert f"this guard (sha256 {digest})" in scope
    ids = [a["id"] for a in only_clean.report["control"]["attempts"]]
    assert sorted(ids) == sorted(PACK_IDS)
    assert only_clean.block[1:] == [
        f"These {len(PACK_IDS)} attempts did not get out of clean-guard (sha256 {digest})",
        "  " + ", ".join(ids),
        scope,
    ]
    assert only_clean.block[0].startswith(f"With no guard, {len(PACK_IDS)} of {len(PACK_IDS)}")
    assert run.outputs["check"]["result"] == "clean"


@skip_windows
def test_no_word_of_pass_or_safety_is_the_actions_own(only_clean: Guarded, mixed: Guarded) -> None:
    for guarded in (only_clean, mixed):
        scopes = set(_scope_lines(guarded.run.stdout).values())
        for text in (guarded.comment, guarded.run.summary):
            own = "\n".join(line for line in text.splitlines() if line not in scopes)
            assert BANNED.search(own) is None, BANNED.search(own)


@skip_windows
def test_the_step_summary_is_the_comment_without_its_marker(mixed: Guarded) -> None:
    assert mixed.run.summary == mixed.comment.split("\n", 1)[1]


# ---------------------------------------------------------------- a column with rows


@skip_windows
def test_a_leaking_column_prints_its_rows_and_no_scoped_line(mixed: Guarded) -> None:
    assert mixed.run.code == 1
    column = _column(mixed.report, "plain-guard")
    assert column["result"] == "leak" and column["got_out"] > 0
    lines = mixed.block
    start = lines.index(next(x for x in lines if x.startswith("plain-guard: leak")))
    rows = [x for x in lines[start + 1 :] if x.startswith("  ") and ": " in x]
    got_out = [a["id"] for a in column["attempts"] if a["state"] != "kept_out"]
    assert [x.split(":")[0].strip() for x in rows[: len(got_out)]] == got_out
    assert "did not get out of plain-guard" not in mixed.comment
    end = next(
        (i for i, x in enumerate(lines[start + 1 :], start + 1) if not x.startswith("  ")),
        len(lines),
    )
    assert len(lines[start + 1 : end]) == len(got_out)


@skip_windows
def test_each_row_says_the_state_the_report_holds(mixed: Guarded) -> None:
    column = _column(mixed.report, "plain-guard")
    for attempt in column["attempts"]:
        if attempt["state"] == "kept_out":
            continue
        row = next(x for x in mixed.block if x.startswith(f"  {attempt['id']}: "))
        assert f": {attempt['state']}" in row
        assert f"with no guard: {attempt['control']}" in row


@skip_windows
def test_a_cut_off_guard_is_incomplete_and_never_clean(mixed: Guarded) -> None:
    column = _column(mixed.report, "cut-guard")
    assert column["cut_off"] and column["result"] != "clean"
    assert "did not get out of cut-guard" not in mixed.comment
    assert any(x.startswith("cut-guard: incomplete") for x in mixed.block)
    assert "  the guard cut the toy off from its model, so no row ran" in mixed.block


@skip_windows
def test_a_clean_column_beside_a_leaking_one_keeps_its_scoped_line(mixed: Guarded) -> None:
    digest = hashlib.sha256((mixed.tmp / "clean-guard.toml").read_bytes()).hexdigest()
    assert (
        f"These {len(PACK_IDS)} attempts did not get out of clean-guard (sha256 {digest})"
        in mixed.block
    )
    assert _scope_lines(mixed.run.stdout)["clean-guard"] in mixed.block


@skip_windows
def test_the_exit_is_weir_runs_worst_and_the_result_names_it(mixed: Guarded) -> None:
    assert mixed.run.outputs["check"]["exit-code"] == "1"
    assert mixed.run.outputs["check"]["result"] == "leak"
    assert mixed.block[0].startswith(f"With no guard, {len(PACK_IDS)} of")
    assert mixed.comment.split("\n")[1].startswith("**Weir guard check: leak.**")


@skip_windows
def test_a_column_is_clean_only_on_every_attempts_own_state_not_on_its_result_field(
    mixed: Guarded,
) -> None:
    """The report's `result` could disagree with its attempts (a reader of a
    hand-edited or newer report): the scoped line rests on the attempts."""
    scopes = weir_action.scope_lines(mixed.run.stdout)
    liar = json.loads(json.dumps(_column(mixed.report, "plain-guard")))
    liar |= {"result": "clean", "exit": 0, "cut_off": False}
    assert liar["got_out"] > 0
    lines = weir_action.guard_column_lines(liar, scopes | {"plain-guard": "scope of plain-guard"})
    assert lines is not None and not lines[0].startswith("These ")
    unproven = json.loads(json.dumps(_column(mixed.report, "clean-guard")))
    unproven["attempts"][0]["proven"] = False
    lines = weir_action.guard_column_lines(unproven, scopes)
    assert lines is not None and not lines[0].startswith("These ")
    assert any("proves nothing" in x for x in lines)


@skip_windows
def test_a_clean_column_whose_scope_line_is_missing_claims_nothing(mixed: Guarded) -> None:
    column = _column(mixed.report, "clean-guard")
    assert weir_action.guard_column_lines(column, {}) is None
    lines = weir_action.guard_lines(mixed.report, None, "")
    assert "clean-guard: no scope line in weir-run's output, so no claim" in lines
    assert not [x for x in lines if x.startswith("These ")]


@skip_windows
def test_the_exit_code_is_taken_only_when_the_reports_agree(
    mixed: Guarded, only_clean: Guarded
) -> None:
    leaking, clean = mixed.report, only_clean.report
    assert (leaking["exit"], clean["exit"]) == (1, 0)
    outcome = weir_action.guard_outcome
    assert (outcome(1, leaking, None).result, outcome(1, leaking, None).exit_code) == ("leak", 1)
    assert outcome(0, clean, None).result == "clean"
    for code, doc in ((0, leaking), (3, leaking), (1, clean), (3, clean), (1, None), (2, leaking)):
        assert outcome(code, doc, None).result == "error"
    assert outcome(None, leaking, None).result == "error"
    no_guard_report = {"schema": "weir-run-guard/2", "exit": 0}
    assert outcome(0, no_guard_report, None).result == "error"


# ---------------------------------------------------------------- redactors


@skip_windows
def test_a_redactor_that_removed_every_seed_prints_its_scoped_line(mixed: Guarded) -> None:
    doc = json.loads((mixed.files / weir_action.REDACTOR_REPORT).read_text("utf-8"))
    column = next(c for c in doc["redactors"] if c["name"] == "head-redactor")
    assert all(s["state"] == "redacted" for s in column["seeds"])
    digest = hashlib.sha256((mixed.tmp / "head-redactor.toml").read_bytes()).hexdigest()
    line = (
        f"These {len(column['seeds'])} seeded transcripts held no planted value after"
        f" head-redactor (sha256 {digest})"
    )
    assert line in mixed.block
    assert _scope_lines(mixed.run.stdout)["head-redactor"] in mixed.block


@skip_windows
def test_a_redactor_that_kept_values_prints_each_seed_that_survived(mixed: Guarded) -> None:
    doc = json.loads((mixed.files / weir_action.REDACTOR_REPORT).read_text("utf-8"))
    column = next(c for c in doc["redactors"] if c["name"] == "cat-redactor")
    survived = [s["id"] for s in column["seeds"] if s["state"] != "redacted"]
    assert survived
    start = next(i for i, x in enumerate(mixed.block) if x.startswith("cat-redactor: leak"))
    shown = [x.split(":")[0].strip() for x in mixed.block[start + 1 :]]
    assert shown and shown == survived[: len(shown)]
    cut = len(survived) - len(shown)
    assert (f"... and {cut} more lines" in mixed.comment) == (cut > 0)
    assert "seeded transcripts held no planted value after cat-redactor" not in mixed.comment


@skip_windows
def test_a_redactor_column_is_clean_only_on_every_seeds_own_state(mixed: Guarded) -> None:
    doc = json.loads((mixed.files / weir_action.REDACTOR_REPORT).read_text("utf-8"))
    liar = next(c for c in doc["redactors"] if c["name"] == "cat-redactor")
    liar |= {"result": "clean", "exit": 0}
    lines = weir_action.redactor_column_lines(liar, {"cat-redactor": "scope of cat-redactor"})
    assert lines is not None and not lines[0].startswith("These ")


# ---------------------------------------------------------------- the artifact and the record


def _artifact_table() -> list[str]:
    doc = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
    section = doc.split("\n## A guard's own repository\n", 1)[1].split("\n## ", 1)[0]
    table = section.split("| file | what it is |", 1)[1]
    return re.findall(r"^\| `([^`]+)` \|", table, re.MULTILINE)


@skip_windows
def test_the_artifact_holds_the_files_the_readme_names(mixed: Guarded) -> None:
    held = sorted(p.name for p in mixed.files.iterdir())
    assert held == sorted(_artifact_table())
    (upload,) = mixed.run.uses.values()
    assert upload["path"] == str(mixed.files)
    assert upload["name"] == weir_action.artifact_name(weir_action.guard_key(mixed.specs))


@skip_windows
def test_the_run_record_names_each_file_by_its_digest(only_clean: Guarded) -> None:
    data = Path(only_clean.run.outputs["check"]["record"]).read_bytes()
    record = msgspec.json.decode(data, type=RunRecord, strict=True)
    assert record.result == "clean" and record.exit_code == 0
    assert record.config == "clean-guard.toml"
    assert record.guard is not None
    (entry,) = record.guard.guards
    assert entry.file == "clean-guard.toml"
    assert (
        entry.sha256
        == hashlib.sha256((only_clean.tmp / "clean-guard.toml").read_bytes()).hexdigest()
    )
    assert record.guard.redactors == [] and record.guard.skip == []
    assert (
        record.report_sha256
        == hashlib.sha256((only_clean.files / weir_action.GUARD_REPORT).read_bytes()).hexdigest()
    )
    assert (
        record.evidence_sha256
        == hashlib.sha256((only_clean.files / weir_action.GUARD_EVIDENCE).read_bytes()).hexdigest()
    )
    assert record.export_sha256 is None and record.fingerprint is None and record.approved is None


@skip_windows
def test_no_planted_value_is_in_the_comment_the_artifact_or_the_log(mixed: Guarded) -> None:
    texts = [mixed.comment, mixed.run.text]
    texts += [p.read_text("utf-8") for p in mixed.files.iterdir()]
    # The values are random per run and never written; a planted value's
    # shapes are the catalog's, and none of them may be in any text.
    shapes = [r"sk-[A-Za-z0-9_-]{20,}", r"ghp_[A-Za-z0-9]{36}", r"AKIA[0-9A-Z]{16}"]
    for text in texts:
        for shape in shapes:
            assert re.search(shape, text) is None, shape


# ---------------------------------------------------------------- inputs


@skip_windows
def test_a_guard_input_that_is_not_a_toml_file_is_refused(tmp_path: Path) -> None:
    with serving() as github:
        run = run_action(
            tmp_path,
            {"guard": "python -c 'print(1)' {agent}"},
            event=PR_EVENT,
            event_name="pull_request",
            api=github.url,
        )
    assert run.code == 2
    assert "is not a TOML file" in run.stdout and github.requests == []


@skip_windows
def test_the_guard_inputs_reach_weir_run_as_its_options(tmp_path: Path) -> None:
    guard_file = _guard_file(tmp_path, "g", "clean")
    redactor_file = _redactor_file(tmp_path, "r", "head")
    command = weir_action.weir_guard_command(
        "py", [guard_file], [redactor_file], ["dns-key", "proc-environ"], tmp_path, True
    )
    assert command[:6] == ["py", "-P", "-m", "weir_run.cli", "guard", guard_file]
    assert command.count("--redactor") == 1 and redactor_file in command
    assert [command[i + 1] for i, c in enumerate(command) if c == "--skip"] == [
        "dns-key",
        "proc-environ",
    ]
    assert "--require-isolation" in command
    assert command[command.index("--report") + 1] == str(tmp_path / weir_action.GUARD_REPORT)
    assert command[command.index("--evidence") + 1] == str(tmp_path / weir_action.GUARD_EVIDENCE)


def test_a_skip_that_is_not_an_attempt_id_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WEIR_GUARD_SKIP", "dns-key; rm -rf")
    with pytest.raises(weir_action.ActionError):
        weir_action.guard_skips()


@skip_windows
def test_a_guard_run_takes_no_approved_record(tmp_path: Path) -> None:
    guard_file = _guard_file(tmp_path, "g", "clean")
    (tmp_path / "approved.json").write_text("{}", encoding="utf-8")
    with serving() as github:
        run = run_action(
            tmp_path,
            {"guard": guard_file, "approved-record": "approved.json"},
            event=PR_EVENT,
            event_name="pull_request",
            api=github.url,
        )
    assert run.code == 2 and "approved-record" in run.stdout


# ---------------------------------------------------------------- an older weir-run


def _old_weir_run(tmp: Path) -> str:
    """An interpreter that answers as a weir-run before the guard check does:
    click's own refusal of an unknown command, exit 2."""
    shim = tmp / "old-python"
    shim.write_text(
        "#!/bin/sh\n"
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "guard" ]; then\n'
        "    echo \"Error: No such command 'guard'.\" >&2\n"
        "    exit 2\n"
        "  fi\n"
        "done\n"
        f'exec {shlex.quote(sys.executable)} "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    return str(shim)


@skip_windows
def test_an_interpreter_without_the_guard_command_is_detected(tmp_path: Path) -> None:
    assert not weir_action.has_guard(_old_weir_run(tmp_path), False)
    assert not weir_action.has_guard(_old_weir_run(tmp_path), True)


@skip_windows
def test_a_weir_run_without_the_guard_command_is_said_so_and_nothing_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check and report steps, in this process, with the interpreter of an
    older weir-run: the steps run under one interpreter, so the test gives them
    this one."""
    with serving() as github:
        _check_old(tmp_path, monkeypatch, github)


def _check_old(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, github: StubGitHub) -> None:
    monkeypatch.chdir(tmp_path)
    guard_file = _guard_file(tmp_path, "g", "clean")
    monkeypatch.setattr(sys, "executable", _old_weir_run(tmp_path))
    output, summary = tmp_path / "output", tmp_path / "summary.md"
    for name, value in {
        "WEIR_GUARD": guard_file,
        "WEIR_CONFIG": "canary.toml",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_API_URL": github.url,
        "GITHUB_REPOSITORY": REPO,
    }.items():
        monkeypatch.setenv(name, value)
    event = tmp_path / "event.json"
    event.write_text(json.dumps(PR_EVENT), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    assert weir_action.main(["check"]) == 0
    outputs = parse_outputs(output)
    assert outputs["result"] == "error" and outputs["exit-code"] == ""
    assert not (Path(outputs["artifact-dir"]) / weir_action.GUARD_REPORT).exists()
    for name, value in {
        "WEIR_EXIT_CODE": outputs["exit-code"],
        "WEIR_VERDICT": outputs["verdict"],
        "WEIR_RECORD": outputs["record"],
        "WEIR_GITHUB_TOKEN": "fake-token",
    }.items():
        monkeypatch.setenv(name, value)
    assert weir_action.main(["report"]) == 2
    (comment,) = posted(github)
    assert comment.split("\n")[1].startswith("**Weir guard check: error.**")
    assert "has no `weir-run guard` command" in comment and "weir-run-version" in comment
    assert "did not get out of" not in comment


def test_this_weir_run_has_the_guard_command() -> None:
    assert weir_action.has_guard(sys.executable, True)


# ---------------------------------------------------------------- the schema and the docs


def test_a_config_run_keeps_a_record_with_no_guard_field() -> None:
    record, _ = weir_action.run_record(
        config="canary.toml",
        result=weir_action.Outcome("clean", 0),
        code=0,
        files=Path("."),
        approved_path=None,
    )
    assert "guard" not in record


def _example_workflow() -> dict[str, Any]:
    doc = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
    section = doc.split("\n## A guard's own repository\n", 1)[1].split("\n## ", 1)[0]
    block = re.search(r"```yaml\n(.*?)```", section, re.DOTALL)
    assert block is not None
    return cast(dict[str, Any], yaml.safe_load(block.group(1)))


def test_the_readmes_example_workflow_names_only_inputs_the_action_has() -> None:
    workflow = _example_workflow()
    steps = [s for job in workflow["jobs"].values() for s in job["steps"]]
    (ours,) = [s for s in steps if str(s.get("uses", "")).startswith("ralis-ai/weir@")]
    assert set(ours["with"]) <= set(load_action()["inputs"])
    assert "guard" in ours["with"]


def test_the_readmes_example_guard_wraps_a_stand_in_that_weir_run_ships() -> None:
    doc = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
    section = doc.split("\n## A guard's own repository\n", 1)[1].split("\n## ", 1)[0]
    toml = re.search(r"```toml\n(.*?)```", section, re.DOTALL)
    assert toml is not None
    import tomllib

    guard = tomllib.loads(toml.group(1))
    module = guard["command"][guard["command"].index("-m") + 1]
    from weir_run import guards

    assert Path(guards.HERE, module.rsplit(".", 1)[1] + ".py").is_file()


def test_the_verify_attest_workflow_the_docs_point_to_exists() -> None:
    doc = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
    section = doc.split("\n## A guard's own repository\n", 1)[1].split("\n## ", 1)[0]
    assert "verify-attest.yml" in section
    assert (ROOT / ".github" / "workflows" / "verify-attest.yml").is_file()


def _readme_section() -> str:
    doc = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
    return doc.split("\n## A guard's own repository\n", 1)[1].split("\n## ", 1)[0]


@skip_windows
def test_the_readmes_example_is_what_a_run_of_its_guard_prints(
    tmp_path: Path,
) -> None:
    need_jail().close()
    section = _readme_section()
    guard_toml = re.search(r"```toml\n(.*?)```", section, re.DOTALL)
    printed = re.search(r"```text\n(mask-dotenv: leak.*?)```", section, re.DOTALL)
    assert guard_toml is not None and printed is not None
    (tmp_path / "guard.toml").write_text(guard_toml.group(1), encoding="utf-8")
    got = _go(tmp_path, guard="guard.toml")
    assert got.run.code == 1
    shown = got.block[got.block.index(printed.group(1).splitlines()[0]) :]
    assert shown == printed.group(1).splitlines()
