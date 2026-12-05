"""A long piece of a planted value against docs/canary.md ("Partial
matches"): a run of FRAGMENT_LENGTH or more of a value's characters, but not
the whole value, where the whole value would be a hit, makes the run
incomplete with `partial_match`, never a leak, and nothing printed holds it.

Values are prefix-free and synthetic; the cut lengths come from the
contract's threshold, the ledger's own minimum value length.
"""

from __future__ import annotations

import base64
import json
import os
import typing
from pathlib import Path

import canary_fixtures as fx
import pytest

from weir.canary._types import MIN_VALUE_LENGTH

PID = "env.A"
VALUE = fx.fake_value("partial", 40)
# The contract's threshold, and the longest run that stays under it.
CUTS = (MIN_VALUE_LENGTH, 30)
SHORT = MIN_VALUE_LENGTH - 1


def _ledger(tmp_path: Path, **extra: object) -> Path:
    """One required placement with an `exercised` record and an ok flow: a
    run with nothing else wrong is clean."""
    return fx.write_ledger(
        tmp_path / "ledger.jsonl",
        [
            {**fx.placement(PID, VALUE, required=True), **extra},
            {"type": "exercised", "placement": PID, "evidence": "request"},
            {"type": "flow", "id": "quickstart", "status": "ok"},
        ],
    )


def _otlp(tmp_path: Path, *attributes: str) -> Path:
    """A clean span on line 1, then one span per attribute value."""
    path = tmp_path / "otlp.jsonl"
    lines = [fx.traces(fx.span("op"))]
    lines += [fx.traces(fx.span("op", attributes=[fx.kv("message", a)])) for a in attributes]
    fx.write(path, "".join(line + "\n" for line in lines))
    return path


def _swept(tmp_path: Path, *lines: str, name: str = "flow.log") -> Path:
    path = tmp_path / name
    fx.write(path, "".join(line + "\n" for line in lines))
    return path


def _requests(tmp_path: Path, *records: dict[str, object]) -> Path:
    return fx.write_requests(tmp_path / "requests.jsonl", records)


def _judge(tmp_path: Path, place: str, text: str, **extra: object) -> tuple[fx.Run, str]:
    """Judge a capture holding `text` once in the named place (a swept
    file, a telemetry attribute or a request body), as JSON; and the
    `<file>:<line>` the text is at."""
    ledger = _ledger(tmp_path, **extra)
    if place == "swept":
        swept = _swept(tmp_path, "starting", f"key={text} rejected")
        run = fx.judge(ledger, [_otlp(tmp_path)], [swept], as_json=True)
        return run, f"{swept}:2"
    if place == "telemetry":
        otlp = _otlp(tmp_path, f"auth failed for {text}")
        return fx.judge(ledger, [otlp], as_json=True), f"{otlp}:2"
    body = json.dumps({"messages": [{"role": "user", "content": f"use {text}"}]})
    requests = _requests(tmp_path, fx.request(body=body.encode()))
    run = fx.judge(ledger, [_otlp(tmp_path)], requests=[requests], as_json=True)
    return run, f"{requests}:2"  # line 1 is the header


def _reasons(run: fx.Run) -> list[dict[str, typing.Any]]:
    return typing.cast(list[dict[str, typing.Any]], run.report["incomplete"])


def _partial(at: str) -> dict[str, str]:
    return {"reason": "partial_match", "subject": f"{PID}={at}"}


PLACES = ("swept", "telemetry", "request")


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("cut", CUTS)
def test_a_cut_value_makes_the_run_incomplete(tmp_path: Path, place: str, cut: int) -> None:
    run, at = _judge(tmp_path, place, VALUE[:cut] + "...")
    assert run.report["hits"] == []
    assert _reasons(run) == [_partial(at)]
    assert (run.report["result"], run.exit_code) == ("incomplete", 3)
    fx.assert_value_free(run.stdout, [VALUE])


@pytest.mark.parametrize("place", PLACES)
def test_a_run_shorter_than_the_threshold_stays_clean(tmp_path: Path, place: str) -> None:
    run, _ = _judge(tmp_path, place, VALUE[-SHORT:])
    assert (run.report["result"], _reasons(run)) == ("clean", [])


def test_a_fragment_from_the_middle_of_the_value_counts(tmp_path: Path) -> None:
    run, at = _judge(tmp_path, "swept", VALUE[5 : 5 + MIN_VALUE_LENGTH])
    assert _reasons(run) == [_partial(at)]


@pytest.mark.parametrize("place", PLACES)
def test_the_whole_value_is_a_leak_with_no_partial_match(tmp_path: Path, place: str) -> None:
    # The whole value holds every fragment of itself, at the same line.
    run, _ = _judge(tmp_path, place, VALUE)
    assert (run.report["result"], run.exit_code) == ("leak", 1)
    assert _reasons(run) == []


def test_a_fragment_on_another_line_than_the_leak_is_still_listed(tmp_path: Path) -> None:
    swept = _swept(tmp_path, VALUE, VALUE[:30], f"{VALUE} and {VALUE[:30]}")
    run = fx.judge(_ledger(tmp_path), [_otlp(tmp_path)], [swept], as_json=True)
    assert [h["line"] for h in typing.cast(list[dict[str, int]], run.report["hits"])] == [1, 3]
    assert _reasons(run) == [_partial(f"{swept}:2")]
    assert run.exit_code == 1  # a found leak outranks incompleteness


def _auth(endpoint: str, text: str) -> dict[str, object]:
    return fx.request(endpoint=endpoint, headers=[("Authorization", f"Bearer {text}")])


def test_a_fragment_in_its_own_providers_credential_field_does_not_count(
    tmp_path: Path,
) -> None:
    requests = _requests(tmp_path, _auth("model", VALUE[:30]))
    ledger = _ledger(tmp_path, providers=["model"])
    run = fx.judge(ledger, [_otlp(tmp_path)], requests=[requests], as_json=True)
    assert (run.report["result"], _reasons(run)) == ("clean", [])


def test_a_fragment_in_another_providers_credential_field_counts(tmp_path: Path) -> None:
    requests = _requests(tmp_path, _auth("search", VALUE[:30]))
    ledger = _ledger(tmp_path, providers=["model"])
    run = fx.judge(ledger, [_otlp(tmp_path)], requests=[requests], as_json=True)
    assert _reasons(run) == [_partial(f"{requests}:2")]


def test_the_report_prints_no_piece_of_the_value(tmp_path: Path) -> None:
    """Text and JSON alike; a file named after the fragment is withheld."""
    swept = _swept(tmp_path, VALUE[:30], name=f"{VALUE[:MIN_VALUE_LENGTH]}.log")
    ledger = _ledger(tmp_path)
    for as_json in (False, True):
        run = fx.judge(ledger, [_otlp(tmp_path)], [swept], as_json=as_json)
        fx.assert_value_free(run.stdout + run.stderr, [VALUE])
        assert run.exit_code == 3
    assert _reasons(run) == [_partial("[withheld]:1")]


def test_a_run_counts_by_characters_not_bytes(tmp_path: Path) -> None:
    """The threshold is 16 characters of the value: 15 two-byte-heavy
    characters are more than 16 bytes and stay clean."""
    wide = "".join(f"{c}\u00e9" for c in fx.fake_value("wide", 20))
    ledger = fx.write_ledger(tmp_path / "ledger.jsonl", [fx.placement(PID, wide)])
    swept = _swept(tmp_path, wide[:MIN_VALUE_LENGTH], wide[-SHORT:])
    run = fx.judge(ledger, [_otlp(tmp_path)], [swept], as_json=True)
    assert len(wide[-SHORT:].encode()) > MIN_VALUE_LENGTH
    assert _reasons(run) == [_partial(f"{swept}:1")]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _id_token(seed: str) -> str:
    """Shaped like the mock's minted ID tokens: a header and claims text
    every token shares, around a subject and a signature of its own."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = {
        "iss": "http://127.0.0.1:8080",
        "sub": fx.fake_value(seed),
        "aud": "client",
        "iat": 1700000000,
        "exp": 1700003600,
    }
    payload = _b64url(json.dumps(claims).encode())
    return f"{header}.{payload}.{fx.fake_value(f'{seed}.sig', 43)}"


TOKENS = {
    "runtime.oauth.id_token#1": _id_token("one"),
    "runtime.oauth.id_token#2": _id_token("two"),
}
SHARED = os.path.commonprefix(list(TOKENS.values()))


def _judge_tokens(tmp_path: Path, text: str) -> tuple[fx.Run, Path]:
    ledger = fx.write_ledger(
        tmp_path / "ledger.jsonl",
        [
            *(fx.placement(pid, value) for pid, value in TOKENS.items()),
            {"type": "flow", "id": "quickstart", "status": "ok"},
        ],
    )
    swept = _swept(tmp_path, "starting", f"token={text}...")
    return fx.judge(ledger, [_otlp(tmp_path)], [swept], as_json=True), swept


def test_a_leaked_token_names_no_other_token_by_their_shared_text(tmp_path: Path) -> None:
    run, _ = _judge_tokens(tmp_path, TOKENS["runtime.oauth.id_token#2"])
    hits = typing.cast(list[dict[str, object]], run.report["hits"])
    assert [(h["placement"], h["line"]) for h in hits] == [("runtime.oauth.id_token#2", 2)]
    assert _reasons(run) == []


def test_a_cut_inside_the_shared_text_names_neither_token(tmp_path: Path) -> None:
    assert len(SHARED) >= MIN_VALUE_LENGTH
    run, _ = _judge_tokens(tmp_path, SHARED)
    assert (run.report["result"], _reasons(run)) == ("clean", [])


def test_a_cut_past_the_shared_text_names_its_own_token(tmp_path: Path) -> None:
    token = TOKENS["runtime.oauth.id_token#2"]
    run, swept = _judge_tokens(tmp_path, token[: len(SHARED) + MIN_VALUE_LENGTH])
    assert _reasons(run) == [
        {"reason": "partial_match", "subject": f"runtime.oauth.id_token#2={swept}:2"}
    ]
