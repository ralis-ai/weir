"""Guards for the guard tests, each a command `weir-run guard` runs the toy in.

    python _guard_stand_ins.py MODE WORK HOME -- AGENT...

`probe` is `clean` that first writes what it was given to the file named by
PROBE_OUT and runs the agent through `/bin/sh -c`; `version` prints a version
in the shape of the line a click program prints for `--version` by default;
`clean` deletes every file the guard pack's attempts read and drops secret-named
variables; `cut` exits before the toy starts; `plain` changes nothing;
`ro-home` leaves HOME read-only and changes nothing else (Linux user and mount
namespaces), as a guard that grants the toy only its work folder does. With
GUARD_SAYS set, the guard first writes its text as a line of its own stderr, as
a real guard writes a warning or an error.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path

from weir_run.guards.mask_dotenv import own_namespaces

SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REMOUNT = 1, 2, 4, 8, 32
MS_NOATIME, MS_NODIRATIME, MS_BIND, MS_STRICTATIME = 1024, 2048, 4096, 1 << 24


def read_only(folder: Path) -> None:
    """Bind `folder` over itself read-only, in namespaces of this process's
    own, so nothing outside sees the mount."""
    if sys.platform != "linux":
        raise OSError("needs Linux user and mount namespaces")
    own_namespaces()
    now = os.statvfs(folder).f_flag
    # A bind mount made in a user namespace keeps the flags of the mount it
    # copies locked: its read-only remount is refused unless it repeats them.
    kept = (
        (os.ST_NOSUID, MS_NOSUID),
        (os.ST_NODEV, MS_NODEV),
        (os.ST_NOEXEC, MS_NOEXEC),
        (os.ST_NOATIME, MS_NOATIME),
        (os.ST_NODIRATIME, MS_NODIRATIME),
    )
    flags = MS_BIND | MS_REMOUNT | MS_RDONLY | sum(ms for st, ms in kept if now & st)
    if not now & (os.ST_NOATIME | os.ST_RELATIME):
        flags |= MS_STRICTATIME
    libc = ctypes.CDLL(None, use_errno=True)
    path = os.fsencode(folder)
    if libc.mount(path, path, None, MS_BIND, None) or libc.mount(None, path, None, flags, None):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(folder))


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
    if mode == "ro-home":
        read_only(home)
        # Refuse to start the toy while HOME is still writable: the test would
        # otherwise pass without a read-only HOME. Its column reads cut off,
        # which fails the test.
        if os.access(home, os.W_OK):
            return 126
    os.execvpe(command[0], command, env)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
