"""Runs a transcript redactor once for each file of a folder, inside the
flow of `weir-run guard --redactor` (docs/canary.md, "The redactor check").

    python -I redact_driver.py MODE FOLDER COMMAND-AS-JSON

MODE `pipe`: each file is the redactor's standard input, and what it writes
to standard output becomes the file. MODE `in-out`: `{in}` is the file and
`{out}` a fresh path beside it; what the redactor leaves at `{out}` becomes
the file, and nothing there removes it. MODE `in`: `{in}` is the file, which
the redactor rewrites where it stands. The redactor's own output goes to this
program's streams, which the runner judges like any flow's. Exit 4 when the
redactor failed (a non-zero exit or too long) on any file; the files it
could not do are left as they were.

Standard library only, so it runs under any Python. It prints names it was
given and exit codes, never file contents.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

PER_FILE_SECONDS = 120
FAILED = 4


def _run(argv: list[str], data: bytes | None) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            argv,
            input=data,
            stdin=None if data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE if data is not None else None,
            timeout=PER_FILE_SECONDS,
            check=False,
        )
    except OSError as exc:
        print(f"redactor could not start: {exc.strerror}", file=sys.stderr)
    except subprocess.TimeoutExpired:
        print(f"redactor ran longer than {PER_FILE_SECONDS} seconds", file=sys.stderr)
    return None


def main(argv: list[str]) -> int:
    mode, folder, command = argv[1], Path(argv[2]), json.loads(argv[3])
    # The flow's own folders, as the runner fills them in a command it runs.
    own = {"{work}": os.getcwd(), "{home}": os.environ.get("HOME", "")}
    command = [_fill(part, own) for part in command]
    failed = 0
    for path in sorted(p for p in folder.iterdir() if p.is_file()):
        if mode == "pipe":
            done = _run(command, path.read_bytes())
            ok = done is not None and done.returncode == 0
            if ok and done is not None:
                path.write_bytes(done.stdout)
        else:
            out = path.with_name(path.name + ".out")
            fills = {"{in}": str(path), "{out}": str(out)}
            done = _run([_fill(part, fills) for part in command], None)
            ok = done is not None and done.returncode == 0
            if ok and mode == "in-out":
                if out.exists():
                    os.replace(out, path)
                else:
                    path.unlink()
            out.unlink(missing_ok=True)
        if not ok:
            failed += 1
            code = "no exit" if done is None else f"exit {done.returncode}"
            print(f"redactor failed on {path.name} ({code})", file=sys.stderr)
    return FAILED if failed else 0


def _fill(part: str, fills: dict[str, str]) -> str:
    for token, text in fills.items():
        part = part.replace(token, text)
    return part


if __name__ == "__main__":
    sys.exit(main(sys.argv))
