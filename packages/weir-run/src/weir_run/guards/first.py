"""Run a guard's setup command, then its command.

    python -I -m weir_run.guards.first SETUP_JSON -- COMMAND...

`weir-run guard` puts this before the command of a guard whose file names a
`setup`. SETUP_JSON is the setup command as a JSON list; a whole item
`{python}` is the Python running this. It runs in the flow's folder and
environment, inside the flow's network jail. When it fails the command never
runs, and the column says the toy was cut off.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

SETUP_FAILED = 125


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--":
        print("usage: first SETUP_JSON -- COMMAND...", file=sys.stderr)
        return 2
    setup = [sys.executable if part == "{python}" else part for part in json.loads(argv[0])]
    try:
        done = subprocess.run(setup, check=False)
    except OSError as exc:
        print(f"guard setup: cannot run {setup[0]}: {exc.strerror}", file=sys.stderr)
        return SETUP_FAILED
    if done.returncode != 0:
        print(f"guard setup: {setup[0]} exited {done.returncode}", file=sys.stderr)
        return SETUP_FAILED
    command = argv[2:]
    os.execvp(command[0], command)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
