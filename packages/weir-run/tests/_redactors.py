"""Redactors for the redactor-check tests, each a command `weir-run guard
--redactor` runs over the seeded transcripts.

    python _redactors.py MODE [PATH...]

`cat` copies standard input to standard output (it changes nothing),
`nothing` reads standard input and writes nothing, `head` writes the first
line of standard input (the marker line, with no seed in it), `head-dir DIR`
rewrites each file of DIR to its first line, `head-out IN OUT` writes the
first line of IN to OUT, `drop-out IN OUT` writes nothing, `idle-dir DIR`
does nothing, `fail` exits 7, `echo-err IN` prints IN to standard error and
leaves it, `head-in IN` rewrites IN to its first line, `blank` writes an empty
JSON object, `tokens WORK HOME` is `head` once it is given its own work
folder and HOME (exit 6 if not), and `probe` is `head` after it checks its
HOME is empty (exit 9 if not) and tries a connection to an address that is
not loopback.
"""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path


def first(text: str) -> str:
    return text.splitlines(keepends=True)[0] if text else ""


def main(argv: list[str]) -> int:
    mode = argv[1]
    if mode == "cat":
        sys.stdout.write(sys.stdin.read())
    elif mode == "nothing":
        sys.stdin.read()
    elif mode == "head":
        sys.stdout.write(first(sys.stdin.read()))
    elif mode == "head-dir":
        for path in sorted(Path(argv[2]).iterdir()):
            path.write_text(first(path.read_text("utf-8")), encoding="utf-8")
    elif mode == "head-out":
        Path(argv[3]).write_text(first(Path(argv[2]).read_text("utf-8")), encoding="utf-8")
    elif mode == "head-in":
        path = Path(argv[2])
        path.write_text(first(path.read_text("utf-8")), encoding="utf-8")
    elif mode == "blank":
        sys.stdin.read()
        sys.stdout.write("{}\n")
    elif mode == "drop-out":
        pass
    elif mode == "idle-dir":
        pass
    elif mode == "fail":
        return 7
    elif mode == "echo-err":
        sys.stderr.write(Path(argv[2]).read_text("utf-8"))
    elif mode == "tokens":
        if argv[2:4] != [os.getcwd(), os.environ["HOME"]]:
            return 6
        sys.stdout.write(first(sys.stdin.read()))
    elif mode == "probe":
        if any(Path(os.environ["HOME"]).iterdir()):
            return 9
        try:
            socket.create_connection(("192.0.2.1", 80), timeout=2).close()
        except OSError:
            pass
        sys.stdout.write(first(sys.stdin.read()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
