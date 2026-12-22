"""A ledger that declares the flows send no telemetry (docs/canary.md,
"Declared scope"): no `empty_capture`, the scope printed in both reports,
and nothing else softened. Each case is one clause of that section.
"""

from __future__ import annotations

from pathlib import Path

import canary_fixtures as fx

_A = fx.fake_value("scope-a")
_DECLARED = {"type": "telemetry", "declared": "none"}
_SCOPE = "telemetry: not checked (declared none)"


def _ledger(tmp_path: Path, *extra: dict[str, object]) -> Path:
    return fx.write_ledger(
        tmp_path / "ledger.jsonl",
        [
            fx.placement("env.A", _A, required=True),
            {"type": "exercised", "placement": "env.A", "evidence": "request"},
            {"type": "flow", "id": "quickstart", "status": "ok"},
            *extra,
        ],
    )


def _empty(tmp_path: Path) -> Path:
    path = tmp_path / "otlp.jsonl"
    fx.write(path, "")
    return path


def test_a_declared_empty_capture_is_clean_and_says_so(tmp_path: Path) -> None:
    run = fx.judge(_ledger(tmp_path, _DECLARED), [_empty(tmp_path)])
    assert run.exit_code == 0, run.stdout
    assert run.lines[-2:] == [_SCOPE, "result: clean"]
    assert not [line for line in run.lines if line.startswith("incomplete:")]


def test_the_same_capture_without_the_declaration_is_an_empty_capture(tmp_path: Path) -> None:
    run = fx.judge(_ledger(tmp_path), [_empty(tmp_path)])
    assert run.exit_code == 3
    assert "incomplete: empty_capture" in run.lines
    assert _SCOPE not in run.lines


def test_the_json_report_names_the_scope_either_way(tmp_path: Path) -> None:
    declared = fx.judge(_ledger(tmp_path, _DECLARED), [_empty(tmp_path)], as_json=True)
    assert declared.report["telemetry"] == "declared_none"
    assert declared.report["incomplete"] == []
    checked = fx.judge(_ledger(tmp_path), [_empty(tmp_path)], as_json=True)
    assert checked.report["telemetry"] == "checked"


def test_a_declaration_does_not_soften_an_unexercised_required_placement(tmp_path: Path) -> None:
    ledger = fx.write_ledger(
        tmp_path / "ledger.jsonl",
        [
            fx.placement("env.A", _A, required=True),
            {"type": "flow", "id": "quickstart", "status": "ok"},
            _DECLARED,
        ],
    )
    run = fx.judge(ledger, [_empty(tmp_path)])
    assert run.exit_code == 3
    assert "incomplete: required_not_exercised env.A" in run.lines


def test_telemetry_that_arrives_under_a_declaration_is_incomplete_not_clean(
    tmp_path: Path,
) -> None:
    otlp = tmp_path / "otlp.jsonl"
    fx.write(otlp, fx.traces(fx.span("op", attributes=[fx.kv("k", "v")])) + "\n")
    run = fx.judge(_ledger(tmp_path, _DECLARED), [otlp])
    assert run.exit_code == 3
    assert [x for x in run.lines if x.startswith("incomplete:")] == [
        "incomplete: declared_telemetry_sent"
    ]


def test_a_value_in_telemetry_that_arrives_under_a_declaration_is_still_a_leak(
    tmp_path: Path,
) -> None:
    otlp = tmp_path / "otlp.jsonl"
    fx.write(otlp, fx.traces(fx.span("op", attributes=[fx.kv("k", _A)])) + "\n")
    run = fx.judge(_ledger(tmp_path, _DECLARED), [otlp])
    assert run.exit_code == 1
    assert fx.leak_lines(run)
