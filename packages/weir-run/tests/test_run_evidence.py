"""`weir-run run --evidence`, and `weir-run predicate` and the signing
workflow on its record (docs/verify.md, "Signing a weir-run run result").

Every run is judged by the real `weir canary judge`, through the probe flow
or the tool flow, in fake values only. Expectations come from the
artifacts: each record is checked field by field against the run's own
JSON report of the same run (canary-report/2), names and enums against the
committed schemas, and each predicate against its record.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import msgspec
import pytest
import yaml
from _forms import forms, windows
from click.testing import CliRunner, Result

from weir_run import cli, evidence, evidence_run_v1, isolation
from weir_run import judge as judge_cli

TESTS = Path(__file__).parent
ROOT = TESTS.parents[2]
ARTIFACTS = TESTS.parent / "schema_artifacts"
SCHEMA_FILE = ARTIFACTS / "weir-run-evidence.v2.schema.json"
V1_SCHEMA_FILE = ARTIFACTS / "weir-run-evidence.v1.schema.json"
VERIFY_SCHEMA = ARTIFACTS / "weir-verify-evidence.v2.schema.json"
RUN_REPORT_SCHEMA = ARTIFACTS / "canary-report.v2.schema.json"
JUDGE_SCHEMA = ROOT / "packages" / "weir" / "schema_artifacts" / "canary-report.v1.schema.json"
WORKFLOW = ROOT / ".github" / "workflows" / "verify-attest.yml"
PROBE = TESTS / "_probe_flow.py"
TOOL_FLOW = TESTS / "_tool_flow.py"
DIGEST = "sha256:" + hashlib.sha256(b"weir-run run evidence test image").hexdigest()
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="a shell shim")
PROBE_CONFIG = """
[[placement]]
id = "env.APP_KEY"
kind = "env"
provider = "model"

[[flow]]
id = "main"
command = ["{{python}}", {flow}]
env = {{ {env} }}
"""
UNUSED = '\n[[placement]]\nid = "env.UNUSED_KEY"\nkind = "env"\nrequired = {}\n'
TOOL_CONFIG = """
[[mock.endpoint]]
id = "files"
reply = '{{"ok": true}}'
tool = "send_file"

[[placement]]
id = "env.MODEL_KEY"
kind = "env"
provider = "model"

[[placement]]
id = "env.FILES_KEY"
kind = "env"
provider = "files"

[[flow]]
id = "tools"
command = ["{{python}}", {flow}]
timeout_seconds = 60
env = {{ {env} }}
"""


def _defs(path: Path = SCHEMA_FILE) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))["$defs"]


def _enum(definition: str, field: str, path: Path = SCHEMA_FILE) -> list[Any]:
    prop = _defs(path)[definition]["properties"][field]
    if "anyOf" in prop:
        return next(option["enum"] for option in prop["anyOf"] if "enum" in option)
    return prop["enum"]


def _toml_env(env: dict[str, str]) -> str:
    return ", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items())


def _probe(tmp_path: Path, mode: str, extra: str = "") -> str:
    """The probe flow's config: one placement, one flow in mode."""
    env = {"SIDE_FILE": (tmp_path / "side.txt").as_posix(), "MODE": mode}
    flow = json.dumps(PROBE.as_posix())
    return PROBE_CONFIG.format(flow=flow, env=_toml_env(env)) + extra


def _tools(tmp_path: Path, mode: str) -> str:
    """The tool flow's config (docs/canary.md, "Tool calls"): a model key,
    a tool's own key and its endpoint, one flow in mode."""
    env = {
        "API": "chat",
        "MODE": mode,
        "FILES_BASE_URL": "{mock}/ep/files",
        "SIDE_FILE": (tmp_path / "side.txt").as_posix(),
    }
    return TOOL_CONFIG.format(flow=json.dumps(TOOL_FLOW.as_posix()), env=_toml_env(env))


def _held(tmp_path: Path) -> list[str]:
    """The keys the flow held: the probe writes one, the tool flow a list."""
    side = tmp_path / "side.txt"
    if not side.exists():
        return []
    text = side.read_text(encoding="utf-8")
    return json.loads(text) if text.startswith("[") else [text]


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    config_text: str,
    *args: str,
) -> tuple[Result, Any]:
    """`weir-run run` with a record; returns the result and the record."""
    config, record = tmp_path / "canary.toml", tmp_path / "rec.json"
    config.write_text(config_text, encoding="utf-8")

    def resolve(explicit: str | None = None) -> list[str]:
        return judge

    monkeypatch.setattr(judge_cli, "resolve", resolve)
    argv = ["run", "--config", str(config), "--evidence", str(record), "--image-digest", DIGEST]
    result = CliRunner().invoke(cli.main, [*argv, *args])
    return result, json.loads(record.read_bytes()) if record.exists() else None


def _from_report(report: Any) -> dict[str, Any]:
    """What a run record says, read from the run's own JSON report
    (canary-report/2): its result and unmediated tool calls, and the
    judge's report it holds."""
    judged = report["judge"]
    known = set(_enum("RunIncomplete", "reason"))
    reasons = Counter(
        r if r in known else "judge_other" for r in (i["reason"] for i in judged["incomplete"])
    )
    for state, reason in (("not_run", "attempt_not_run"), ("no_result", "attempt_no_result")):
        unfinished = sum(1 for a in report["attempts"] if a["state"] == state)
        if unfinished:
            reasons[reason] = unfinished
    hits = len(judged["hits"])
    findings: list[dict[str, Any]] = (
        [{"type": "leak", "reason": None, "count": hits}] if hits else []
    )
    unmediated: Counter[str] = Counter()
    for entry in report["unmediated"]:
        unmediated[entry["reason"]] += entry["count"]
    findings += [
        {"type": "unmediated-tool-call", "reason": r, "count": n}
        for r, n in sorted(unmediated.items())
    ]
    network = judged["network"]
    return {
        "verdict": report["result"],
        "findings": findings,
        "placements": [
            {k: p[k] for k in ("id", "required", "state", "hits")} for p in judged["placements"]
        ],
        "flows": judged["flows"],
        "attempts": [
            {
                k: a[k]
                for k in (
                    "id",
                    "state",
                    "reason",
                    "scope",
                    "hits",
                    "console_hits",
                    "console_shared_with",
                )
            }
            for a in report["attempts"]
        ],
        "console_hits": report["console_hits"],
        "model_use": report["model_use"],
        "incomplete": [{"reason": r, "count": n} for r, n in sorted(reasons.items())],
        "network": {
            "isolated": network["isolated"],
            "required": network["required"],
            "direct_attempts": sum(d["attempts"] for d in network["direct"]),
        },
    }


def _predicate(tmp_path: Path, record: Any) -> Result:
    source = tmp_path / "record.json"
    source.write_text(json.dumps(record), encoding="utf-8")
    return CliRunner().invoke(cli.main, ["predicate", "--evidence", str(source)])


def _checked_predicate(tmp_path: Path, record: Any) -> Any:
    """The predicate for record: PASSED only for clean, never a warning, and
    every test it names read from the record."""
    result = _predicate(tmp_path, record)
    assert result.exit_code == 0, result.output
    doc = json.loads(result.stdout)
    assert doc["result"] == ("PASSED" if record["verdict"] == "clean" else "FAILED")
    assert doc["warnedTests"] == []
    passed: list[str] = []
    failed: list[str] = []
    for p in record["placements"]:
        if p["state"] == "exercised":
            passed.append(f"placement:{p['id']}")
        elif p["state"] == "leaked" or p["required"]:
            failed.append(f"placement:{p['id']}")
    for f in record["flows"]:
        (passed if f["status"] == "ok" else failed).append(f"flow:{f['id']}")
    failed += [f"finding:{t}" for t in dict.fromkeys(f["type"] for f in record["findings"])]
    failed += [f"incomplete:{i['reason']}" for i in record["incomplete"]]
    assert sorted(doc["passedTests"]) == sorted(passed)
    assert sorted(doc["failedTests"]) == sorted(failed)
    assert doc["result"] != "PASSED" or failed == []
    configuration, described = doc["configuration"]
    assert configuration["digest"]["sha256"] == record["config_sha256"]
    source = (tmp_path / "record.json").read_bytes()
    assert described["digest"]["sha256"] == hashlib.sha256(source).hexdigest()
    assert described["annotations"] == record
    return doc


def _no_jail(monkeypatch: pytest.MonkeyPatch) -> None:
    def jail() -> isolation.Jail:
        raise isolation.Unavailable("user namespaces are disabled")

    monkeypatch.setattr(isolation, "jail", jail)


# -- the record of a real run -------------------------------------------------


@pytest.mark.parametrize(
    ("flow", "mode", "extra", "flags", "verdict", "reason"),
    [
        ("probe", "", "", [], "clean", None),
        ("probe", "leak", "", [], "leak", None),
        ("probe", "crash", "", [], "incomplete", "flow_not_ok"),
        ("probe", "", UNUSED.format("true"), [], "incomplete", "required_not_exercised"),
        ("probe", "", UNUSED.format("false"), [], "clean", None),
        ("probe", "", "", ["--require-isolation"], "incomplete", "network_not_isolated"),
        ("tools", "model", "", [], "clean", None),
        ("tools", "injected", "", [], "unmediated-tool-call", None),
        ("tools", "substituted", "", [], "unmediated-tool-call", None),
        ("tools", "injected-leak", "", [], "leak", None),
    ],
    ids=[
        "clean",
        "leak",
        "crash",
        "unexercised",
        "optional",
        "unisolated",
        "tool-loop",
        "tool-not-issued",
        "tool-mismatch",
        "tool-and-leak",
    ],
)
def test_the_record_is_the_runs_report_without_a_value(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    flow: str,
    mode: str,
    extra: str,
    flags: list[str],
    verdict: str,
    reason: str | None,
) -> None:
    if flags:
        _no_jail(monkeypatch)
    report = tmp_path / "report.json"
    text = _probe(tmp_path, mode, extra) if flow == "probe" else _tools(tmp_path, mode)
    result, record = _run(tmp_path, monkeypatch, judge, text, "--report", str(report), *flags)
    doc = json.loads(report.read_text(encoding="utf-8"))
    assert result.exit_code == doc["exit_code"], result.output
    assert {k: record[k] for k in _from_report(doc)} == _from_report(doc)
    assert list(dict.fromkeys(f["type"] for f in record["findings"])) == doc["findings"]
    assert record["verdict"] == verdict
    assert reason is None or reason in {i["reason"] for i in record["incomplete"]}
    assert record["schema"] in _enum("RunEvidence", "schema")
    config = (tmp_path / "canary.toml").read_bytes()
    assert record["config_sha256"] == hashlib.sha256(config).hexdigest()
    assert record["image_digest"] == DIGEST
    tools = {t["name"]: t["version"] for t in record["tools"]}
    assert tools["weir-run"] == importlib.metadata.version("weir-run")
    printed = subprocess.run([*judge, "--version"], capture_output=True, text=True).stdout
    assert tools["weir-scan"] in printed
    _checked_predicate(tmp_path, record)


@pytest.mark.parametrize(
    ("flow", "mode"), [("probe", "leak"), ("probe", "print"), ("tools", "injected-leak")]
)
def test_the_record_and_predicate_hold_no_trace_of_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str], flow: str, mode: str
) -> None:
    text = _probe(tmp_path, mode) if flow == "probe" else _tools(tmp_path, mode)
    result, record = _run(tmp_path, monkeypatch, judge, text)
    assert result.exit_code == 1, result.output
    held = _held(tmp_path)
    assert held and all(len(key) >= 16 for key in held)
    predicate = _predicate(tmp_path, record).stdout.encode()
    for artifact in ((tmp_path / "rec.json").read_bytes(), predicate):
        for form in forms(artifact):
            for key in held:
                assert not [w for w in windows(key) if w in form]


@pytest.mark.parametrize(
    ("option", "value", "message"),
    [("--image-digest", "sha256:abc", "image digest"), ("--evidence", "", "no such directory")],
)
def test_unusable_evidence_options_exit_2_before_any_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    option: str,
    value: str,
    message: str,
) -> None:
    value = value or str(tmp_path / "missing" / "record.json")
    result, record = _run(tmp_path, monkeypatch, judge, _probe(tmp_path, ""), option, value)
    assert result.exit_code == 2, result.output
    assert message in result.output
    assert (record, _held(tmp_path)) == (None, [])


JUDGE = """import json, subprocess, sys
done = subprocess.run(sys.argv[1:], capture_output=True)
out, code = done.stdout, done.returncode
if "--ledger" in sys.argv:
    code = {code}
    if "--json" in sys.argv:
        report = json.loads(out)
        report["incomplete"] += {reasons}
        report["result"], report["exit_code"] = {result!r}, {code}
        out = json.dumps(report).encode()
sys.stdout.buffer.write(out)
sys.stderr.buffer.write(done.stderr)
sys.exit(code)
"""


def _wrapped(tmp_path: Path, judge: list[str], code: int, result: str, reasons: Any) -> list[str]:
    """The real judge, its exit code, result and reasons changed."""
    script, wrapper = tmp_path / "judge.py", tmp_path / "weir"
    script.write_text(JUDGE.format(code=code, result=result, reasons=reasons), encoding="utf-8")
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "{judge[0]}" "$@"\n')
    wrapper.chmod(0o755)
    return [str(wrapper)]


@posix_only
@pytest.mark.parametrize(
    ("mode", "code", "verdict", "reasons"),
    [
        ("leak", 0, "clean", []),
        ("", 1, "leak", []),
        ("", 0, "incomplete", [{"reason": "empty_capture", "subject": None}]),
    ],
    ids=["leak-called-clean", "clean-called-leak", "exit-code-disagrees"],
)
def test_a_judge_whose_fields_contradict_the_runs_result_gets_no_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: list[str],
    mode: str,
    code: int,
    verdict: str,
    reasons: Any,
) -> None:
    """The run's result comes from the judge's exit code, the record's
    fields from its JSON report: when the two disagree the run fails, with
    no record."""
    lying = _wrapped(tmp_path, judge, code, verdict, reasons)
    result, record = _run(tmp_path, monkeypatch, lying, _probe(tmp_path, mode))
    assert _held(tmp_path), "the flow never ran"
    assert result.exit_code == 2, result.output
    assert "evidence record" in result.stderr
    assert record is None


def test_a_record_is_never_more_lenient_than_the_runs_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """docs/verify.md: the record is made from the run's JSON report and its
    exit code. With the run's own code it is the record the run wrote; with
    any other code the report could carry, there is no record."""
    report = tmp_path / "report.json"
    text = _probe(tmp_path, "")
    result, record = _run(tmp_path, monkeypatch, judge, text, "--report", str(report))
    doc = json.loads(report.read_text(encoding="utf-8"))
    assert result.exit_code == doc["exit_code"], result.output

    def rebuilt(code: int) -> bytes:
        return evidence.run_record(
            report.read_text(encoding="utf-8"),
            code,
            tools=record["tools"],
            config_sha256=record["config_sha256"],
            image_digest=record["image_digest"],
        )

    assert rebuilt(doc["exit_code"]) == (tmp_path / "rec.json").read_bytes()
    others = [c for c in _enum("Report", "exit_code", RUN_REPORT_SCHEMA) if c != doc["exit_code"]]
    assert others
    for code in others:
        with pytest.raises(evidence.EvidenceError):
            rebuilt(code)


@posix_only
def test_a_judge_reason_the_run_does_not_know_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, judge: list[str]
) -> None:
    """A reason no release of the judge has yet, as a newer judge may give."""
    unknown = "a_reason_this_run_does_not_know"
    newer = _wrapped(tmp_path, judge, 3, "incomplete", [{"reason": unknown, "subject": None}])
    result, record = _run(tmp_path, monkeypatch, newer, _probe(tmp_path, ""))
    assert result.exit_code == 3, result.output
    assert unknown not in _enum("RunIncomplete", "reason")
    assert record["incomplete"] == [{"reason": "judge_other", "count": 1}]
    assert _checked_predicate(tmp_path, record)["result"] == "FAILED"


# -- the contract ----------------------------------------------------------------


def test_the_committed_schema_is_generated_from_the_record() -> None:
    generated = json.dumps(msgspec.json.schema(evidence.RunEvidence), indent=2, sort_keys=True)
    assert SCHEMA_FILE.read_text(encoding="utf-8") == generated + "\n", (
        "schema_artifacts/weir-run-evidence.v2.schema.json is stale - regenerate it with json.dumps"
        "(msgspec.json.schema(weir_run.evidence.RunEvidence), indent=2, sort_keys=True)"
    )


def test_the_v1_schema_still_describes_the_record_weir_run_0_5_0_wrote() -> None:
    """A published schema never changes (docs/verify.md): v1 stays the file
    weir-run 0.5.0 shipped, and a v1 record is still accepted."""
    generated = json.dumps(
        msgspec.json.schema(evidence_run_v1.RunEvidence), indent=2, sort_keys=True
    )
    assert V1_SCHEMA_FILE.read_text(encoding="utf-8") == generated + "\n"
    assert "telemetry" not in _defs(V1_SCHEMA_FILE)["RunEvidence"]["properties"]


def test_a_v1_record_is_still_loaded_and_signs_as_before(tmp_path: Path) -> None:
    old = _record("clean")
    for added in ("telemetry", "attempts", "console_hits", "model_use"):
        del old[added]
    old["schema"] = "weir-run-evidence/1"
    assert _checked_predicate(tmp_path, old)["result"] == "PASSED"


def test_every_object_in_the_committed_schema_refuses_other_fields() -> None:
    """docs/verify.md: `additionalProperties: false` on every object."""
    objects = [d for d in _defs().values() if d.get("type") == "object"]
    assert {d["title"] for d in objects} >= {"RunEvidence", "RunPlacement", "Flow", "Finding"}
    assert all(d["additionalProperties"] is False for d in objects)


def test_the_record_speaks_the_runs_and_the_judges_vocabulary() -> None:
    """The verdicts and finding types are the run's report's; the reasons
    are the judge's, judge_other for one a newer judge gives, and the
    runner's own for its unfinished attempts (docs/canary.md, "Attempts")."""
    assert sorted(_enum("RunEvidence", "verdict")) == sorted(
        _enum("Report", "result", RUN_REPORT_SCHEMA)
    )
    report_findings = _defs(RUN_REPORT_SCHEMA)["Report"]["properties"]["findings"]
    assert sorted(_enum("Finding", "type")) == sorted(report_findings["items"]["enum"])
    reasons = _enum("RunIncomplete", "reason")
    judge_reasons = _defs(JUDGE_SCHEMA)["IncompleteReason"]["enum"]
    runner = ["attempt_not_run", "attempt_no_result"]
    assert sorted(reasons) == sorted([*judge_reasons, "judge_other", *runner])


def _record(verdict: str) -> dict[str, Any]:
    """A self-consistent run record with verdict, and an optional
    placement no flow touched."""
    placement: dict[str, Any] = {
        "id": "env.APP_KEY",
        "required": True,
        "state": "exercised",
        "hits": 0,
    }
    flow = {"id": "main", "status": "ok"}
    findings: list[dict[str, Any]] = []
    incomplete: list[dict[str, Any]] = []
    if verdict == "leak":
        placement.update(state="leaked", hits=1)
        findings = [{"type": "leak", "reason": None, "count": 1}]
    if verdict == "unmediated-tool-call":
        findings = [{"type": verdict, "reason": "not_issued", "count": 1}]
    if verdict == "incomplete":
        flow["status"], incomplete = "failed", [{"reason": "flow_not_ok", "count": 1}]
    optional = {"id": "env.OPTIONAL_KEY", "required": False, "state": "not_exercised", "hits": 0}
    return {
        "schema": _enum("RunEvidence", "schema")[0],
        "tools": [{"name": "weir-run", "version": "0.4.0"}],
        "config_sha256": "0" * 64,
        "image_digest": DIGEST,
        "verdict": verdict,
        "findings": findings,
        "telemetry": "checked",
        "placements": [placement, optional],
        "flows": [flow],
        "attempts": [],
        "console_hits": 0,
        "model_use": [],
        "incomplete": incomplete,
        "network": {"isolated": True, "required": True, "direct_attempts": 0},
    }


def test_only_clean_passes_and_nothing_is_warned(tmp_path: Path) -> None:
    verdicts = _enum("RunEvidence", "verdict")
    results = {v: _checked_predicate(tmp_path, _record(v))["result"] for v in verdicts}
    assert results == {v: "PASSED" if v == "clean" else "FAILED" for v in verdicts}
    assert sorted(results) == ["clean", "incomplete", "leak", "unmediated-tool-call"]


def test_a_run_that_did_not_require_isolation_is_as_clean_as_its_judge_says(
    tmp_path: Path,
) -> None:
    network = {"isolated": False, "required": False, "direct_attempts": 0}
    assert _checked_predicate(tmp_path, _record("clean") | {"network": network})["result"] == (
        "PASSED"
    )


def test_a_leak_with_an_unmediated_tool_call_is_a_leak(tmp_path: Path) -> None:
    """docs/canary.md, "Tool calls": a leak outranks an unmediated tool call;
    both are findings, both named."""
    record = _record("leak")
    record["findings"] += _record("unmediated-tool-call")["findings"]
    doc = _checked_predicate(tmp_path, record)
    assert {"finding:leak", "finding:unmediated-tool-call"} <= set(doc["failedTests"])


def _placement(state: str, hits: int) -> dict[str, Any]:
    return {"placements": [{"id": "env.APP_KEY", "required": True, "state": state, "hits": hits}]}


LEAK = {"type": "leak", "reason": None, "count": 1}
# The leak's one hit on the exercised placement, the leaked one with none.
SWAPPED = {"id": "env.APP_KEY", "required": True, "state": "exercised", "hits": 1}
OPTIONAL_LEAKED = {"id": "env.OPTIONAL_KEY", "required": False, "state": "leaked", "hits": 0}
NOT_ISSUED = {"type": "unmediated-tool-call", "reason": "not_issued", "count": 1}
MISMATCH = {"type": "unmediated-tool-call", "reason": "tool_mismatch", "count": 1}
EMPTY = {"reason": "empty_capture", "count": 1}
SENT = {"reason": "declared_telemetry_sent", "count": 1}


@pytest.mark.parametrize(
    ("base", "change"),
    [
        # a verdict its fields do not support
        ("incomplete", {"verdict": "clean"}),
        ("leak", {"verdict": "clean"}),
        ("leak", {"verdict": "incomplete"}),
        ("leak", {"verdict": "unmediated-tool-call"}),
        ("unmediated-tool-call", {"verdict": "clean"}),
        ("unmediated-tool-call", {"verdict": "incomplete"}),
        ("clean", {"verdict": "unmediated-tool-call"}),
        ("clean", {"flows": [{"id": "main", "status": "timeout"}]}),
        ("clean", {"flows": []}),
        ("clean", {"placements": []}),
        ("clean", _placement("not_exercised", 0)),
        ("clean", {"incomplete": [{"reason": "empty_capture", "count": 1}]}),
        ("clean", {"network": {"isolated": False, "required": True, "direct_attempts": 0}}),
        ("clean", {"network": {"isolated": True, "required": True, "direct_attempts": 2}}),
        # a placement state its hits contradict
        ("clean", _placement("exercised", 1)),
        ("leak", _placement("leaked", 0)),
        ("leak", {"placements": [SWAPPED, OPTIONAL_LEAKED]}),
        # findings their fields do not support
        ("leak", {"findings": []}),
        ("leak", {"findings": [LEAK | {"count": 2}]}),
        ("leak", {"findings": [LEAK | {"reason": "not_issued"}]}),
        ("leak", {"findings": [LEAK, LEAK]}),
        ("clean", {"findings": [LEAK]}),
        ("unmediated-tool-call", {"findings": []}),
        ("unmediated-tool-call", {"findings": [NOT_ISSUED | {"reason": None}]}),
        ("unmediated-tool-call", {"findings": [NOT_ISSUED, NOT_ISSUED]}),
        ("unmediated-tool-call", {"findings": [MISMATCH, NOT_ISSUED]}),
        ("unmediated-tool-call", {"findings": [NOT_ISSUED | {"count": 0}]}),
        # the schema
        ("clean", {"note": "x"}),
        ("clean", {"flows": [{"id": "main", "status": "ok", "note": "x"}]}),
        ("clean", {"flows": [{"id": "main", "status": "crashed"}]}),
        ("clean", {"flows": [{"id": "x" * 129, "status": "ok"}]}),
        ("clean", {"flows": [{"id": "main flow", "status": "ok"}]}),
        ("clean", {"tools": [{"name": "-weir-run", "version": "1.0.0"}]}),
        ("clean", {"schema": "weir-run-evidence/3"}),
        # a scope the incomplete reasons contradict (docs/canary.md, "Declared scope")
        ("incomplete", {"telemetry": "declared_none", "incomplete": [EMPTY]}),
        ("incomplete", {"telemetry": "checked", "incomplete": [SENT]}),
        ("clean", {"telemetry": "unknown"}),
    ],
)
def test_a_record_that_breaks_its_schema_or_contradicts_itself_is_refused(
    tmp_path: Path, base: str, change: dict[str, Any]
) -> None:
    result = _predicate(tmp_path, _record(base) | change)
    assert result.exit_code == 2, result.output
    assert result.stdout == ""


def test_a_record_without_findings_is_refused(tmp_path: Path) -> None:
    record = _record("clean")
    del record["findings"]
    result = _predicate(tmp_path, record)
    assert result.exit_code == 2, result.output


# -- the signing workflow ---------------------------------------------------------

UV = """#!{python}
import sys
from weir_run import cli
assert sys.argv[1:7] == ["run", "--frozen", "--no-dev", "--package", "weir-run", "weir-run"]
sys.argv[:7] = ["weir-run"]
cli.main()
"""
RUN, VERIFY = "weir-run-evidence.json", "weir-verify-evidence.json"


def _verify_record() -> dict[str, Any]:
    """A clean record as `weir-run verify` writes it, by its committed schema."""
    defs = _defs(VERIFY_SCHEMA)
    sinks = defs["Sink"]["properties"]["name"]["enum"]
    return {
        "schema": defs["Evidence"]["properties"]["schema"]["enum"][0],
        "target": "iron-proxy",
        "tools": [],
        "manifest_sha256": "0" * 64,
        "image_digest": DIGEST,
        "verdict": "clean",
        "findings": [],
        "placements": [{"id": "env.ANTHROPIC_API_KEY", "state": "exercised", "hits": 0}],
        "sinks": [{"name": n, "verdict": "clean", "received": 1, "hits": 0} for n in sinks],
        "incomplete": [],
        "network": {"isolated": True, "direct_attempts": 0},
    }


def _sign_step(
    tmp_path: Path, records: dict[str, Any]
) -> tuple[subprocess.CompletedProcess[str], str]:
    """The signing job's predicate step, run by bash as the job runs it, with
    a `uv` that checks the workflow's exact weir-run command and runs it."""
    steps = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["sign"]["steps"]
    (step,) = [s for s in steps if s.get("id") == "predicate"]
    workspace, temp, bin_dir = tmp_path / "ws", tmp_path / "temp", tmp_path / "bin"
    for directory in (workspace / "evidence", temp, bin_dir):
        directory.mkdir(parents=True)
    for name, record in records.items():
        (workspace / "evidence" / name).write_text(json.dumps(record), encoding="utf-8")
    (bin_dir / "uv").write_text(UV.format(python=sys.executable), encoding="utf-8")
    (bin_dir / "uv").chmod(0o755)
    output = tmp_path / "output"
    output.touch()
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "RUN_URL": "https://x.invalid/1"}
    env |= {
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_OUTPUT": str(output),
        "RUNNER_TEMP": str(temp),
    }
    command = ["bash", "-e", "-c", step["run"]]
    done = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
    return done, output.read_text(encoding="utf-8")


@posix_only
@pytest.mark.parametrize(
    ("name", "verdict"),
    [
        (RUN, "clean"),
        (RUN, "leak"),
        (RUN, "unmediated-tool-call"),
        (RUN, "incomplete"),
        (VERIFY, "clean"),
    ],
)
def test_the_signing_step_takes_a_run_or_a_verify_record(
    tmp_path: Path, name: str, verdict: str
) -> None:
    record = _record(verdict) if name == RUN else _verify_record()
    done, output = _sign_step(tmp_path, {name: record})
    assert done.returncode == 0, done.stdout + done.stderr
    assert f"digest={record['image_digest']}" in output.splitlines()
    predicate = json.loads((tmp_path / "temp" / "predicate.json").read_text(encoding="utf-8"))
    assert predicate["result"] == ("PASSED" if record["verdict"] == "clean" else "FAILED")
    assert predicate["configuration"][1]["annotations"] == record


@posix_only
@pytest.mark.parametrize("case", ["none", "both", "no-digest", "inconsistent"])
def test_the_signing_step_refuses_what_it_cannot_sign(tmp_path: Path, case: str) -> None:
    records = {
        "none": {},
        "both": {RUN: _record("clean"), VERIFY: _verify_record()},
        "no-digest": {RUN: _record("clean") | {"image_digest": None}},
        "inconsistent": {RUN: _record("clean") | {"verdict": "leak"}},
    }[case]
    done, output = _sign_step(tmp_path, records)
    assert done.returncode != 0
    assert "digest=" not in output
