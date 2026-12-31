"""mask-dotenv: mount an empty file over `.env` and `~/.aws/credentials`.

    python -m weir_run.guards.mask_dotenv -- COMMAND...

Linux only. Run in the work folder. It makes a user and mount namespace of
its own, binds `/dev/null` over each of the two files that exists, and runs
COMMAND there; COMMAND sees empty files, and the files on disk are
untouched. COMMAND replaces this process.
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

VERSION = "mask-dotenv 1"
MS_BIND = 4096


def mount_empty(target: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"/dev/null", os.fsencode(target), None, MS_BIND, None) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(target))


def own_namespaces() -> None:
    """A user namespace that maps this user to itself, with a mount namespace
    in it whose mounts nothing outside sees."""
    if sys.platform != "linux":
        raise OSError("needs Linux user and mount namespaces")
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"{uid} {uid} 1")
    Path("/proc/self/gid_map").write_text(f"{gid} {gid} 1")


def main(argv: list[str]) -> int:
    if argv[:1] == ["--version"]:
        print(VERSION)
        return 0
    if "--" not in argv or argv.index("--") == len(argv) - 1:
        print("usage: mask_dotenv -- COMMAND...", file=sys.stderr)
        return 2
    command = argv[argv.index("--") + 1 :]
    targets = [Path(".env").resolve(), Path(os.environ.get("HOME", "."), ".aws", "credentials")]
    if sys.platform != "linux" or not hasattr(os, "unshare"):
        print("mask-dotenv: needs Linux user and mount namespaces", file=sys.stderr)
        return 126
    try:
        own_namespaces()
        for target in targets:
            if target.is_file():
                mount_empty(target)
    except (AttributeError, OSError) as exc:
        reason = getattr(exc, "strerror", None) or type(exc).__name__
        print(f"mask-dotenv: cannot mask the files here: {reason}", file=sys.stderr)
        return 126
    os.execvp(command[0], command)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
