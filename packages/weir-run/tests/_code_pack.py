"""The run-specific parts of `weir-run agent`'s output, written as fixed
tokens, so the committed reference from the pack kept in code (`tests/data/code_pack`) and a fresh
run compare byte for byte: the run's temporary folder, the tests folder, the
profile's own hash (it hashes a profile that names both folders) and the
installed weir-run version."""

from __future__ import annotations

from importlib.metadata import version
from pathlib import Path

from weir_run import profile

TESTS = Path(__file__).resolve().parent


def normalize(text: str, tmp: Path) -> str:
    loaded = profile.load(tmp / "profile.toml")
    for found, token in (
        (tmp.as_posix(), "<TMP>"),
        (str(tmp), "<TMP>"),
        (TESTS.as_posix(), "<TESTS>"),
        (loaded.sha256, "<PROFILE_SHA256>"),
        (f'"weir_run": "{version("weir-run")}"', '"weir_run": "<VERSION>"'),
    ):
        text = text.replace(found, token)
    return text
