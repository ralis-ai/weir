"""Canary values against docs/canary.md "Canary values".

Provider shapes are judged by weir's own catalog: each value a ledger would
plant must pass its class's eligibility pattern, none of its reject patterns
and its distinct-character floor, read from the committed catalog file (the
runner never imports weir).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from weir_run.shapes import (
    BANNED_WORDS,
    SHAPES,
    ByteSource,
    acceptable,
    generate,
    overlaps,
    shaped,
)

CATALOG = (
    Path(__file__).parents[2] / "weir" / "src" / "weir" / "catalog" / "bundled" / "catalog.json"
)
CLASS_OF_SHAPE = {
    "openai": "openai_api_key",
    "anthropic": "anthropic_api_key",
    "github": "github_token",
    "google": "google_api_key",
    "google-aq": "google_api_key",
    "aws-access-key-id": "aws_access_key_id",
}
# Seeded, so a test reads the same draws on every run and fails only when the
# code or the catalog changes. The 24th raw value this seed draws for the
# github, google, google-aq and openai shapes has a body opening "FAke",
# which the catalog rejects and generate() refuses.
SEED = 22541


def _catalog_class(name: str) -> dict[str, Any]:
    sources: list[dict[str, Any]] = json.loads(CATALOG.read_text())["sources"]
    return next(s for s in sources if s["name"] == name)


# The AWS values the catalog has no class for: a secret access key, a session
# token and a Bedrock API key are not shapes any catalog pattern matches.
NO_CATALOG_CLASS = {"aws-secret-access-key", "aws-session-token", "bedrock-api-key"}


def test_every_provider_shape_maps_to_a_catalog_class_or_is_named_without_one() -> None:
    assert set(SHAPES) - {"generic"} == set(CLASS_OF_SHAPE) | NO_CATALOG_CLASS


@pytest.mark.parametrize("shape", sorted(CLASS_OF_SHAPE))
def test_shaped_values_are_keys_to_weirs_catalog(shape: str) -> None:
    eligibility = _catalog_class(CLASS_OF_SHAPE[shape])["eligibility"]
    make = shaped(ByteSource(SEED), shape)
    for _ in range(50):
        # Ledger.plant draws through generate(); the other values and ids it
        # passes can only refuse more.
        value = generate(make, (), ())
        assert re.fullmatch(eligibility["pattern"], value)
        assert not any(re.fullmatch(r, value) for r in eligibility["reject_patterns"])
        # weir counts distinct characters after the class's prefix, which is
        # the shape's prefix here: over the whole value, sk-proj- alone
        # supplies 7 of the 8.
        (body,) = SHAPES[shape].parts(value)
        assert len(set(body)) >= eligibility["min_distinct_chars"]


# The first aws-access-key-id body this seed's raw stream draws holds 7
# different characters, one below the catalog's floor.
BELOW_FLOOR_SEED = 84302


def test_a_body_below_the_catalogs_distinct_floor_is_drawn_again() -> None:
    """docs/canary.md "Canary values": weir's catalog does not call a value
    a key when its body holds too few different characters, so a ledger
    never plants one."""
    shape = SHAPES["aws-access-key-id"]
    floor = _catalog_class(CLASS_OF_SHAPE["aws-access-key-id"])["eligibility"]["min_distinct_chars"]
    raw = ByteSource(BELOW_FLOOR_SEED).choose(shape.alphabet, shape.body_length)
    assert len(set(raw)) == floor - 1, "pick a seed whose first raw body sits one below the floor"
    value = generate(shaped(ByteSource(BELOW_FLOOR_SEED), "aws-access-key-id"), (), ())
    (body,) = shape.parts(value)
    assert len(set(body)) >= floor


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_bodies_use_only_alphanumerics_after_the_prefix(shape: str) -> None:
    value = shaped(ByteSource(), shape)()
    prefix = SHAPES[shape].prefix
    assert value.startswith(prefix)
    assert re.fullmatch(r"[A-Za-z0-9]+", value[len(prefix) :])
    # JSON and URL escaping leave such a value unchanged.
    assert json.dumps(value) == f'"{value}"'


def test_generic_values_carry_no_provider_prefix() -> None:
    prefixes = [s.prefix for s in SHAPES.values() if s.prefix]
    value = shaped(ByteSource(SEED), "generic")()
    assert not any(value.startswith(p) for p in prefixes)


def test_values_are_fresh_from_the_csprng() -> None:
    values = {shaped(ByteSource(), "generic")() for _ in range(20)}
    assert len(values) == 20


def test_a_seed_reproduces_the_stream_and_another_seed_does_not() -> None:
    def stream(seed: int) -> list[str]:
        make = shaped(ByteSource(seed), "openai")
        return [make() for _ in range(3)]

    assert stream(7) == stream(7)
    assert stream(7) != stream(8)
    assert len(set(stream(7))) == 3


@pytest.mark.parametrize("word", BANNED_WORDS)
def test_banned_words_are_rejected_in_any_case(word: str) -> None:
    assert not acceptable(f"Ab3{word.lower()}9Zk2", [], [])
    assert not acceptable(f"Ab3{word}9Zk2", [], [])


def test_generate_redraws_until_acceptable() -> None:
    draws = iter(["xxTESTxxxxxxxxxxxxxx", "takenvalue0000000000", "freshvalue1111111111"])
    assert generate(lambda: next(draws), ["takenvalue0000000000"], []) == "freshvalue1111111111"


def test_a_value_sharing_a_6_character_run_with_an_id_is_rejected() -> None:
    # Exactly 6 shared characters (QUICKS) is a run; 5 (QUICK) is not.
    assert overlaps("ab12QUICKSzz", "flow.QUICKSTART")
    assert not acceptable("ab12QUICKSzz", [], ["flow.QUICKSTART"])
    assert not overlaps("ab12QUICKzzzzzzz", "flow.QUICKSTART")
    assert acceptable("ab12QUICKzzzzzzz", [], ["flow.QUICKSTART"])
