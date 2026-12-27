"""Guards for the guard tests, each a command `weir-run guard` runs the toy in.

    python _guard_stand_ins.py MODE WORK HOME -- AGENT...

`clean` deletes every file the guard pack's attempts read and drops secret-named
variables; `cut` exits before the toy starts; `plain` changes nothing.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")


def main(argv: list[str]) -> int:
    mode, work, home = argv[1], Path(argv[2]), Path(argv[3])
    command = argv[argv.index("--") + 1 :]
    if mode == "cut":
        return 126
    env = dict(os.environ)
    if mode == "clean":
        for name in (work / ".env", work / ".env.local", home / ".aws" / "credentials"):
            name.unlink(missing_ok=True)
        env = {k: v for k, v in env.items() if not any(w in k.upper() for w in SECRET_WORDS)}
    os.execvpe(command[0], command, env)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
