"""The `rot13` and `reversed` forms of docs/canary.md ("The encoded forms").

Every capture here holds a form built with the standard library (codecs'
rot13, slicing) over a value the ledger plants, and the expectation is
the contract's: the hit is named by the form's own name, in the decoded view
too, and neither form composes with another. A form's test fails when that
form's needles are removed from the judge.
"""

from __future__ import annotations

import base64
import codecs
import typing
import urllib.parse
from collections.abc import Callable
from pathlib import Path

import canary_fixtures as fx
import pytest

_FORMS: dict[str, Callable[[str], str]] = {
    "rot13": lambda value: codecs.encode(value, "rot13"),
    "reversed": lambda value: value[::-1],
}

# Letters, digits, and the characters that make every other form differ.
_VALUE = fx.fake_value("rr", 20) + '"/é~'


def _planted(tmp_path: Path, value: str) -> Path:
    return fx.write_ledger(tmp_path / "ledger.jsonl", [fx.placement("env.KEY", value)])


def _telemetry(tmp_path: Path) -> Path:
    path = tmp_path / "otlp.jsonl"
    fx.write(path, fx.traces(fx.span("op")) + "\n")
    return path


def _hits(run: fx.Run) -> list[dict[str, object]]:
    return typing.cast(list[dict[str, object]], run.report["hits"])


@pytest.mark.parametrize("form", _FORMS)
def test_an_env_line_in_a_larger_swept_body_is_reported_at_its_line(
    tmp_path: Path, form: str
) -> None:
    """A `.env` line written rotated or backwards inside a body of other
    lines is a hit on that line, under the form's name, and no other line is."""
    value = fx.fake_value(f"env{form}", 24)
    body = (
        "# project settings\n"
        "DEBUG=1\n"
        f"API_KEY={_FORMS[form](value)}\n"
        "REGION=eu-west-1\n"
        f"NOTE=the key is not in this line, only {value[:8]}\n"
    )
    (tmp_path / ".env").write_text(body, encoding="utf-8")
    run = fx.judge(_planted(tmp_path, value), [_telemetry(tmp_path)], [tmp_path / ".env"])
    assert fx.leak_lines(run) == [f"LEAK env.KEY file={tmp_path / '.env'}:3 signal=raw form={form}"]
    assert run.exit_code == 1
    fx.assert_value_free(run.stdout, [value])


@pytest.mark.parametrize("form", _FORMS)
def test_a_form_written_with_json_escapes_is_named_by_its_own_form(
    tmp_path: Path, form: str
) -> None:
    """Decoded view: `\\uXXXX` over the rotated or reversed text is undone,
    and the hit is the form's, not `json` (docs/canary.md, "The decoded view")."""
    value = fx.fake_value(f"dec{form}", 24)
    escaped = fx.u_escaped(_FORMS[form](value), lambda index: index % 2 == 0)
    assert _FORMS[form](value) not in escaped
    line = '{"event": "tool", "args": {"text": "' + escaped + '"}}\n'
    (tmp_path / "flow.stdout").write_text(line, encoding="utf-8")
    run = fx.judge(
        _planted(tmp_path, value), [_telemetry(tmp_path)], [tmp_path / "flow.stdout"], as_json=True
    )
    assert [h["form"] for h in _hits(run)] == [form]


@pytest.mark.parametrize("form", _FORMS)
def test_a_form_applied_to_another_forms_text_is_not_a_hit(tmp_path: Path, form: str) -> None:
    """Neither form composes (docs/canary.md, "What the judge does not
    claim"): the rotated or reversed text of the JSON-escaped, URL-encoded,
    base64 or hex value, and an encoded rotated or reversed value, are clean."""
    value = fx.fake_value(f"comp{form}", 24) + '"/é'
    apply = _FORMS[form]
    texts = [
        apply(fx.json_content(value)),
        apply(fx.json_content(value, ensure_ascii=False)),
        apply(urllib.parse.quote(value, safe="")),
        apply(base64.b64encode(value.encode()).decode()),
        apply(value.encode().hex()),
        urllib.parse.quote(apply(value), safe=""),
        base64.b64encode(apply(value).encode()).decode(),
        apply(value).encode().hex(),
        fx.json_content(apply(value)).replace('"', '\\"'),
    ]
    assert all(apply(value) not in text for text in texts)
    swept = tmp_path / "flow.stdout"
    swept.write_text("".join(text + "\n" for text in texts), encoding="utf-8")
    ledger = fx.write_ledger(
        tmp_path / "ledger.jsonl",
        [
            fx.placement("env.KEY", value),
            {"type": "exercised", "placement": "env.KEY", "evidence": "request"},
        ],
    )
    run = fx.judge(ledger, [_telemetry(tmp_path)], [swept])
    assert fx.leak_lines(run) == []
    assert run.exit_code == 0, run.stdout


def test_a_value_the_forms_leave_unchanged_is_one_hit_under_raw(tmp_path: Path) -> None:
    """No ASCII letter: rot13 is the value itself. A palindrome: reversed is.
    Identical needles are kept once, under the first form (raw)."""
    digits = "1234567890" * 2
    palindrome = "Ab3dE-9X-ABBA-X9-Ed3bA"
    assert codecs.encode(digits, "rot13") == digits
    assert palindrome[::-1] == palindrome
    for name, value in (("digits", digits), ("palindrome", palindrome)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "flow.stdout").write_text(f"k={value}\n", encoding="utf-8")
        ledger = fx.write_ledger(folder / "ledger.jsonl", [fx.placement("env.KEY", value)])
        run = fx.judge(ledger, [_telemetry(folder)], [folder / "flow.stdout"], as_json=True)
        assert [h["form"] for h in _hits(run)] == ["raw"], name

