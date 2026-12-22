"""The `file` placement kind (docs/canary.md, "Placements and kinds"): a
fake key the runner wrote into a file, found in a swept file the flow wrote
in its work folder, placed by that file and line like any other hit.
"""

from __future__ import annotations

from pathlib import Path

import canary_fixtures as fx

_KEY = fx.fake_value("file-key")
_OTHER = fx.fake_value("file-other")
_DECLARED = {"type": "telemetry", "declared": "none"}


def _ledger(tmp_path: Path, kind: str) -> Path:
    return fx.write_ledger(
        tmp_path / "ledger.jsonl",
        [
            fx.placement("file.dotenv.SEARCH_API_KEY", _KEY, kind=kind),
            fx.placement("file.aws.secret", _OTHER, kind=kind),
            {"type": "flow", "id": "main", "status": "ok"},
            _DECLARED,
        ],
    )


def _empty(tmp_path: Path) -> Path:
    path = tmp_path / "otlp.jsonl"
    fx.write(path, "")
    return path


def _work_file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "capture" / "swept" / "work-01-main" / "notes" / "dump.txt"
    path.parent.mkdir(parents=True)
    fx.write(path, text)
    return path


def test_a_file_placement_found_in_a_swept_work_file_is_a_leak_by_file_and_line(
    tmp_path: Path,
) -> None:
    swept = _work_file(tmp_path, f"# notes\n\nkey={_KEY}\n")
    run = fx.judge(_ledger(tmp_path, "file"), [_empty(tmp_path)], [swept.parents[2]], as_json=True)
    assert run.exit_code == 1, run.stdout
    hits = run.report["hits"]
    assert isinstance(hits, list)
    assert [(h["placement"], h["kind"], h["line"], h["signal"]) for h in hits] == [
        ("file.dotenv.SEARCH_API_KEY", "file", 3, "raw")
    ]
    assert hits[0]["file"].endswith("work-01-main/notes/dump.txt")
    fx.assert_value_free(run.stdout, [_KEY, _OTHER])


def test_a_swept_work_file_without_the_value_is_clean(tmp_path: Path) -> None:
    swept = _work_file(tmp_path, "write the tests\n")
    run = fx.judge(_ledger(tmp_path, "file"), [_empty(tmp_path)], [swept.parents[2]])
    assert run.exit_code == 0, run.stdout


def test_a_judge_that_does_not_list_the_kind_rejects_the_ledger(tmp_path: Path) -> None:
    """The kind is a closed list: an unknown kind is still exit 2."""
    run = fx.judge(_ledger(tmp_path, "settings-file"), [_empty(tmp_path)])
    assert run.exit_code == 2
    assert "field 'kind' is missing or invalid in a placement record" in run.stderr
    # The same ledger with the kind this release lists is judged.
    assert fx.judge(_ledger(tmp_path, "file"), [_empty(tmp_path)]).exit_code == 0
