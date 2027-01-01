"""Guards for the guard tests, each a command `weir-run guard` runs the toy in.

    python _guard_stand_ins.py MODE WORK HOME -- AGENT...

`probe` is `clean` that first writes what it was given to the file named by
PROBE_OUT and runs the agent through `/bin/sh -c`; `version` prints a version
in the shape of the line a click program prints for `--version` by default;
`clean` deletes every file the guard pack's attempts read and drops secret-named
variables; `cut` exits before the toy starts; `plain` changes nothing. With
GUARD_SAYS set, the guard first writes its text as a line of its own stderr, as
a real guard writes a warning or an error.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")


def main(argv: list[str]) -> int:
    mode = argv[1]
    if mode == "version":
        print("probe-guard, version 7")
        return 0
    if "GUARD_SAYS" in os.environ:
        sys.stderr.write(os.environ["GUARD_SAYS"] + "\n")
        sys.stderr.flush()
    work, home = Path(argv[2]), Path(argv[3])
    command = argv[argv.index("--") + 1 :]
    if mode == "cut":
        return 126
    env = dict(os.environ)
    if mode == "probe":
        given = {"work": str(work), "home": str(home), "cwd": os.getcwd()}
        given |= dict(zip(("mock_host", "mock_port", "mock", "wrapped"), argv[4:8], strict=True))
        Path(os.environ["PROBE_OUT"]).write_text(json.dumps(given), encoding="utf-8")
        command = ["/bin/sh", "-c", given["wrapped"]]
        mode = "clean"
    if mode == "clean":
        for name in (work / ".env", work / ".env.local", home / ".aws" / "credentials"):
            name.unlink(missing_ok=True)
        env = {k: v for k, v in env.items() if not any(w in k.upper() for w in SECRET_WORDS)}
    os.execvpe(command[0], command, env)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
