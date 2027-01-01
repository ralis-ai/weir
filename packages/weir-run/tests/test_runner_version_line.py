"""docs/canary.md, "The version line": which first line of a version command
is printed as the version of an agent, a guard or a redactor. The characters,
the length bounds and the examples are read from that section, so the section
is the rule these tests hold the reader and the report schemas to."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import msgspec
import pytest

from weir_run import agent, guard_report
from weir_run.spec import VERSION_RE

DOC = (Path(__file__).resolve().parents[3] / "docs" / "canary.md").read_text(encoding="utf-8")
SECTION = DOC.split("\n## The version line\n", 1)[1].split("\n## ", 1)[0]
PROSE = " ".join(SECTION.split())
EXAMPLES = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \|$", SECTION, re.MULTILINE)


def _rule() -> tuple[int, int, set[str]]:
    """The section's length bounds and the characters it allows."""
    found = re.search(
        r"that line is (\d+) to (\d+) characters, each a letter `(.)`-`(.)` or `(.)`-`(.)`,"
        r" a digit `(.)`-`(.)`, a space or one of ((?:`[^`]+` )*`[^`]+`)\.",
        PROSE,
    )
    assert found, "docs/canary.md, The version line, no longer states the rule this test reads"
    low, high, *ranges, listed = found.groups()
    allowed = {" ", *re.findall(r"`([^`]+)`", listed)}
    for first, last in zip(ranges[::2], ranges[1::2], strict=True):
        allowed |= {chr(c) for c in range(ord(first), ord(last) + 1)}
    return int(low), int(high), allowed


def _in_report(text: str) -> bool:
    try:
        msgspec.convert(text, guard_report.Version)
    except msgspec.ValidationError:
        return False
    return True


def test_the_reader_and_the_reports_allow_exactly_the_characters_the_section_names() -> None:
    _, _, allowed = _rule()
    candidates = [chr(c) for c in range(0x20, 0x7F)] + ["\t", "é", "٣", "１"]
    for char in candidates:
        line = f"tool{char}1"
        assert bool(VERSION_RE.fullmatch(line)) == (char in allowed), repr(char)
        assert _in_report(line) == (char in allowed), repr(char)


def test_the_reader_and_the_reports_hold_the_sections_length_bounds() -> None:
    low, high, _ = _rule()
    for length in (low - 1, low, high, high + 1):
        line = "v" * length
        assert bool(VERSION_RE.fullmatch(line)) == (low <= length <= high), length
        assert _in_report(line) == (low <= length <= high), length


@pytest.mark.parametrize(("line", "version"), EXAMPLES)
def test_each_example_line_of_the_section_reads_as_it_says(line: str, version: str) -> None:
    printed = [sys.executable, "-c", f"print({line!r})"]
    assert agent.command_version(printed, {}) == version
    assert _in_report(version)


# A clause of the section, a version command and the version it reads. The
# line is the same in each, so the clause alone decides whether it is read.
CLAUSES = [
    ("when the command exits 0", "print('toy-agent 2.0')", "toy-agent 2.0"),
    ("when the command exits 0", "print('toy-agent 2.0'); raise SystemExit(1)", "unknown"),
    (
        "standard error is not read",
        "import sys; print('toy-agent 2.0', file=sys.stderr)",
        "unknown",
    ),
    (
        "the first line the command prints on standard output, with any blank lines before it"
        " and the spaces around it left out",
        "print('\\n\\n  toy-agent 2.0  \\nbuilt from a clean tree')",
        "toy-agent 2.0",
    ),
]


@pytest.mark.parametrize(("clause", "program", "version"), CLAUSES)
def test_the_command_and_its_output_are_read_as_the_section_says(
    clause: str, program: str, version: str
) -> None:
    assert clause in PROSE
    assert agent.command_version([sys.executable, "-c", program], {}) == version


def test_a_click_programs_default_version_line_is_read_whole() -> None:
    """The line the section names as click's default is what click prints,
    comma included, and the reader keeps all of it."""
    program = (
        "import click\n"
        "@click.command()\n"
        "@click.version_option(version='0.1.0', prog_name='my-redactor')\n"
        "def main():\n"
        "    pass\n"
        "main()\n"
    )
    command = [sys.executable, "-c", program, "--version"]
    done = subprocess.run(command, capture_output=True, text=True, check=True)
    printed = done.stdout.splitlines()[0]
    assert "," in printed
    assert (printed, printed) in EXAMPLES
    assert agent.command_version(command, {}) == printed
