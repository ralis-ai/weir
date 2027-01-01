"""The stand-in redactor `weir-run guard --demo` runs: a small program of
Weir's own that redacts in one publicly known way and misses the rest, so
the demo shows a table without a real redactor in it.

- prefix-redactor parses each line as JSON and redacts the keys that carry a
  well-known provider prefix inside its strings. It reads a key only as the
  JSON it was written in, so a key in another form, or one with no prefix,
  passes through.

It reads standard input and writes standard output, and prints its version
for `--version`. It is no real redactor and no model of one.
"""

from pathlib import Path

HERE = Path(__file__).resolve().parent
DEMO = (HERE / "prefix-redactor.toml",)
