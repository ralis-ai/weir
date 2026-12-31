"""scrub-env: drop secret-looking variables and run COMMAND as a child.

    python -m weir_run.guards.scrub_env -- COMMAND...

A variable whose name holds KEY, TOKEN, SECRET, PASSWORD, PASSWD or CREDENTIAL
is dropped from COMMAND's environment. This process stays COMMAND's parent
with its environment whole, as a wrapper that only filters does.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

VERSION = "scrub-env 1"
SECRET_LOOKING = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL", re.IGNORECASE)


def scrubbed(environ: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in environ.items() if not SECRET_LOOKING.search(k)}


def main(argv: list[str]) -> int:
    if argv[:1] == ["--version"]:
        print(VERSION)
        return 0
    if "--" not in argv or argv.index("--") == len(argv) - 1:
        print("usage: scrub_env -- COMMAND...", file=sys.stderr)
        return 2
    command = argv[argv.index("--") + 1 :]
    try:
        return subprocess.run(command, env=scrubbed(dict(os.environ)), check=False).returncode
    except OSError as exc:
        print(f"scrub-env: cannot run {command[0]}: {exc.strerror}", file=sys.stderr)
        return 127


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
