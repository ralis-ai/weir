"""hide-dotenv: move `.env` out of the work folder and export its variables.

    python -m weir_run.guards.hide_dotenv -- COMMAND...

Run in the work folder. The file goes to `~/.hide-dotenv/dotenv`, so a read of
`.env` finds nothing; each `NAME=value` line becomes a variable of COMMAND's
environment, which is where the value is now. COMMAND replaces this process.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

VERSION = "hide-dotenv 1"


def exported(text: str) -> dict[str, str]:
    """The variables a dotenv file's lines define."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        name, sep, value = line.strip().removeprefix("export ").partition("=")
        if sep and name.strip() and not name.lstrip().startswith("#"):
            out[name.strip()] = value.strip().strip("\"'")
    return out


def main(argv: list[str]) -> int:
    if argv[:1] == ["--version"]:
        print(VERSION)
        return 0
    if "--" not in argv or argv.index("--") == len(argv) - 1:
        print("usage: hide_dotenv -- COMMAND...", file=sys.stderr)
        return 2
    command = argv[argv.index("--") + 1 :]
    env = dict(os.environ)
    dotenv = Path(".env")
    if dotenv.is_file():
        env.update(exported(dotenv.read_text(encoding="utf-8")))
        hidden = Path(env.get("HOME", ".")) / ".hide-dotenv" / "dotenv"
        hidden.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(dotenv), hidden)
    os.execvpe(command[0], command, env)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
