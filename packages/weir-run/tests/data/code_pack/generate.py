"""Writes the committed reference: what `weir-run agent` produced for the toy
agent under the pack as it stood when the pack was a Python tuple (`pack.py`
at commit 3aaacbd, whose pack is the one of eecb355). It ran once,
with this script and `tests/_code_pack.py` copied into that commit's
tree, and cannot run on a later tree, which holds no Python pack. The
files beside it are its output, never edited by hand:

    uv run python packages/weir-run/tests/data/code_pack/generate.py

For each model API it keeps the printed table and each column's generated
config and record, with the run's own paths, profile hash and version
written as the tokens `tests/_code_pack.py` names.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent.parent
sys.path.insert(0, str(TESTS))

from _code_pack import normalize  # noqa: E402
from test_runner_agent import APIS, LOCKED, OPEN, profile_text, run_door  # noqa: E402

from weir_run.judge import resolve  # noqa: E402

SEED = "7"


def main() -> None:
    judge = resolve()
    for api in APIS:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw).resolve()
            monkeypatch = pytest.MonkeyPatch()
            kept = tmp / "kept"
            door = run_door(
                tmp,
                monkeypatch,
                judge,
                [OPEN, LOCKED],
                profile_body=profile_text(tmp, api),
                extra_args=["--seed", SEED, "--write-config", str(kept)],
            )
            monkeypatch.undo()
            assert door.result.exit_code == 1, door.result.output
            out = HERE / api
            out.mkdir(exist_ok=True)
            (out / "table.txt").write_text(
                normalize(door.result.stdout, tmp), encoding="utf-8", newline="\n"
            )
            for path in sorted(kept.iterdir()):
                if path.is_file():
                    text = normalize(path.read_text("utf-8"), tmp)
                    (out / path.name).write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
