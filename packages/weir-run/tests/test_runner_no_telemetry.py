"""A flow that declares it sends no telemetry (docs/canary.md, "Declared
scope": the scope is printed in every report).

Every run is the real runner and the real `weir canary judge`, in fake
values. Each expectation is read from the run's own artifacts: the text
report, its JSON report (canary-report/2, with the judge's report inside)
and the evidence record of the same run, never typed beside them.
"""

from __future__ import annotations

import hashlib
import json
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import weir_action
from click.testing import CliRunner

from weir_run import cli, evidence
from weir_run import judge as judge_cli

FLOW = Path(__file__).parent / "_silent_flow.py"
DIGEST = "sha256:" + hashlib.sha256(b"no-telemetry test image").hexdigest()
CONFIG = """{declaration}
[[placement]]
id = "env.APP_KEY"
kind = "env"
provider = "model"

[[flow]]
id = "main"
command = ["{{python}}", "{flow}"]
env = {{ MODE = "{mode}" }}
"""
SCOPE_LINE = "telemetry: not checked (declared none)"


class Run:
    def __init__(self, exit_code: int, text: str, report: Any, record: Any) -> None:
        self.exit_code = exit_code
        self.text = text
        self.report = report
        self.judged = report["judge"]
        self.record = record

    @property
    def reasons(self) -> list[str]:
        return [i["reason"] for i in self.judged["incomplete"]]


def _use(monkeypatch: pytest.MonkeyPatch, command: list[str]) -> None:
    def resolve(explicit: str | None = None) -> list[str]:
        return command

    monkeypatch.setattr(judge_cli, "resolve", resolve)


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    mode: str,
    *,
    declared: bool,
) -> Run:
    config = tmp_path / "canary.toml"
    declaration = 'telemetry = "none"\n' if declared else ""
    config.write_text(
        CONFIG.format(declaration=declaration, flow=FLOW.as_posix(), mode=mode), encoding="utf-8"
    )
    report, record = tmp_path / "report.json", tmp_path / "record.json"
    _use(monkeypatch, judge)
    argv = ["run", "--config", str(config), "--report", str(report), "--evidence", str(record)]
    result = CliRunner().invoke(cli.main, [*argv, "--image-digest", DIGEST])
    return Run(
        result.exit_code,
        result.stdout,
        json.loads(report.read_text(encoding="utf-8")),
        json.loads(record.read_text(encoding="utf-8")) if record.exists() else None,
    )


def test_a_flow_that_declares_no_telemetry_is_clean_and_says_what_it_did_not_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "", declared=True)
    assert run.exit_code == 0, run.text
    assert run.judged["incomplete"] == []
    coverage = run.judged["coverage"]
    assert coverage["spans"] + coverage["log_records"] + coverage["metric_data_points"] == 0
    # The scope is in the text report, the JSON report and the record.
    lines = run.text.rstrip().splitlines()
    assert lines[-2:] == [SCOPE_LINE, "result: clean"], run.text
    assert run.judged["telemetry"] == "declared_none"
    assert run.record["telemetry"] == run.judged["telemetry"]
    assert run.record["schema"] == evidence.RUN_SCHEMA
    assert run.record["verdict"] == run.report["result"] == "clean"
    assert run.record["incomplete"] == []


def test_the_same_flow_without_the_declaration_is_still_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "", declared=False)
    assert run.exit_code == 3, run.text
    assert run.reasons == ["empty_capture"]
    assert run.judged["telemetry"] == "checked"
    assert run.record["telemetry"] == "checked"
    assert SCOPE_LINE not in run.text
    assert run.record["incomplete"] == [{"reason": "empty_capture", "count": 1}]


@pytest.mark.parametrize(
    ("mode", "code", "result", "reasons"),
    [
        ("no-model", 3, "incomplete", ["required_not_exercised"]),
        ("crash", 3, "incomplete", ["flow_not_ok"]),
        ("leak-console", 1, "leak", []),
        ("leak-request", 1, "leak", []),
        ("leak-unmocked", 1, "leak", []),
    ],
)
def test_declaring_no_telemetry_softens_no_other_sink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    mode: str,
    code: int,
    result: str,
    reasons: list[str],
) -> None:
    declared = _run(tmp_path, monkeypatch, judge, mode, declared=True)
    assert declared.exit_code == code, declared.text
    assert declared.report["result"] == result
    assert declared.reasons == reasons
    # What the declaration changed is only the telemetry reason: the same
    # flow undeclared reports the same, plus the empty capture.
    undeclared = _run(tmp_path, monkeypatch, judge, mode, declared=False)
    assert undeclared.exit_code == code
    assert undeclared.reasons == sorted([*reasons, "empty_capture"])
    assert declared.judged["hits"] == undeclared.judged["hits"]
    assert declared.judged["placements"] == undeclared.judged["placements"]
    assert declared.judged["flows"] == undeclared.judged["flows"]
    assert declared.record["verdict"] == result
    assert declared.record["telemetry"] == "declared_none"
    assert SCOPE_LINE in declared.text


def test_a_leak_to_a_request_that_is_not_the_model_names_that_sink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "leak-unmocked", declared=True)
    [hit] = run.judged["hits"]
    assert hit["signal"] == "requests"
    assert hit["sink"] not in (None, "model")


def test_a_leak_to_the_console_is_found_in_the_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    run = _run(tmp_path, monkeypatch, judge, "leak-console", declared=True)
    [hit] = run.judged["hits"]
    assert hit["placement"] == "env.APP_KEY"
    assert hit["signal"] == "raw"
    assert hit["file"].startswith("capture/swept/flow-")


@pytest.mark.parametrize(
    ("mode", "code", "result"), [("span", 3, "incomplete"), ("span-leak", 1, "leak")]
)
def test_telemetry_that_arrives_contradicts_the_declaration_and_is_still_judged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    mode: str,
    code: int,
    result: str,
) -> None:
    run = _run(tmp_path, monkeypatch, judge, mode, declared=True)
    assert run.exit_code == code, run.text
    assert run.report["result"] == result
    assert run.reasons == ["declared_telemetry_sent"]
    assert run.judged["coverage"]["spans"] == 1
    assert len(run.judged["hits"]) == (1 if mode == "span-leak" else 0)
    assert run.record["incomplete"] == [{"reason": "declared_telemetry_sent", "count": 1}]
    assert run.record["verdict"] == result


@pytest.mark.skipif(sys.platform == "win32", reason="a shell shim")
def test_a_judge_that_does_not_know_the_declaration_is_refused_before_any_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """An older weir-scan would reject the ledger or leave the scope out of
    its report: the run must not start with it."""
    # What a released weir-scan prints: the real judge's sample report
    # without the field this change added.
    sample = subprocess.run(
        [*judge, "canary", "judge", "--sample", "--json"], capture_output=True, check=False
    )
    report = json.loads(sample.stdout)
    assert report.pop("telemetry") == "checked"
    (tmp_path / "sample.json").write_text(json.dumps(report), encoding="utf-8")
    older = tmp_path / "weir"
    older.write_text(
        '#!/bin/sh\nif [ "$3" = "--help" ]; then echo "--requests"; exit 0; fi\n'
        f'if [ "$3" = "--sample" ]; then cat "{tmp_path / "sample.json"}"; exit 1; fi\nexit 9\n',
        encoding="utf-8",
    )
    older.chmod(older.stat().st_mode | stat.S_IXUSR)
    config = tmp_path / "canary.toml"
    text = CONFIG.format(declaration='telemetry = "none"\n', flow=FLOW.as_posix(), mode="")
    config.write_text(text, encoding="utf-8")
    _use(monkeypatch, [str(older)])
    result = CliRunner().invoke(cli.main, ["run", "--config", str(config)])
    assert result.exit_code == 2, result.output
    assert "declared no-telemetry scope" in result.stderr
    assert "flow main" not in result.output, "a flow ran"


def test_only_none_is_a_telemetry_declaration(tmp_path: Path) -> None:
    from weir_run import config as config_module
    from weir_run.spec import SpecError

    path = tmp_path / "canary.toml"
    text = CONFIG.format(declaration='telemetry = "some"\n', flow=FLOW.as_posix(), mode="")
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SpecError, match="telemetry must be"):
        config_module.load(path)


def test_the_actions_comment_and_summary_keep_the_declared_scope_of_a_real_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """The action shows only the report lines it knows: a declared run's
    scope line must be one of them, even when a long report is cut."""
    run = _run(tmp_path, monkeypatch, judge, "", declared=True)
    body = weir_action.render(run.exit_code, run.text, key="k", config="c", run_url=None)
    assert SCOPE_LINE in body
    lines = [f"LEAK env.K{i:04d} file=f:{i} signal=raw form=raw" for i in range(200)]
    cut, _ = weir_action._shown([*lines, *run.text.splitlines()], 60000)  # pyright: ignore[reportPrivateUsage]
    assert SCOPE_LINE in cut
    undeclared = _run(tmp_path, monkeypatch, judge, "", declared=False)
    assert SCOPE_LINE not in weir_action.render(
        undeclared.exit_code, undeclared.text, key="k", config="c", run_url=None
    )
