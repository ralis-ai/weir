"""Canary values: the shapes registry and the generator (docs/canary.md,
"Canary values").

A planted value is a provider's documented prefix followed by random
characters from `[A-Za-z0-9]` only, so software that checks a key's prefix
or length accepts it and JSON and URL escaping leave it unchanged. The
prefixes and body lengths here are the ones weir's own catalog judges keys
by (`packages/weir/src/weir/catalog/bundled/catalog.json`, each class's
`eligibility.pattern`), and a body always holds at least
`MIN_DISTINCT_CHARS` different characters, the catalog's floor, so a canary
is a key the pattern scan would also call a key. `generic` has no prefix: it
is the shape for fixtures and tests, which never carry a real provider
prefix.

Values come from a CSPRNG, fresh each run. A seed swaps in a deterministic
HMAC-SHA256 stream for local reproduction only; the `random` module is
banned repo-wide (pyproject.toml, G1).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import string
from collections.abc import Callable, Iterable
from dataclasses import dataclass

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits

# weir's catalog demotes values holding these words (its `reject_patterns`
# are case-insensitive), which would distort a comparison with the pattern
# scan on the same capture. A value never holds one, in any letter case.
BANNED_WORDS = ("FAKE", "TEST", "EXAMPLE", "DEMO", "PLACEHOLDER", "REDACTED")
_BANNED = re.compile("|".join(BANNED_WORDS), re.IGNORECASE)

# Ids are printed in reports, so no id may hold a run of this many
# consecutive characters of any value (docs/canary.md, the ledger).
ID_OVERLAP = 6

# weir's catalog demotes a key whose body holds fewer different characters
# than this (each provider class's `min_distinct_chars`), counting only what
# follows the class's prefix, as `sk-proj-` alone holds 7. Only a shape knows
# where its prefix ends, so the floor is kept where a body is drawn, not by
# acceptable(), which reads whole values. Short bodies need it: about 1
# aws-access-key-id body in 56,000 falls below it.
MIN_DISTINCT_CHARS = 8


@dataclass(frozen=True)
class Shape:
    prefix: str
    body_length: int
    alphabet: str = ALNUM
    # A shape drawn from a word list: `body_length` words joined by `-`,
    # then `digits` digits. Its body is the whole value.
    words: tuple[str, ...] = ()
    digits: int = 0

    def parts(self, value: str) -> tuple[str, ...]:
        """The part of a value of this shape drawn at random: all of it
        after the prefix every value of the shape carries. None, for a
        value without that prefix."""
        return (value[len(self.prefix) :],) if value.startswith(self.prefix) else ()

    def draw(self, source: ByteSource, tries: int = 1000) -> str:
        """A value of this shape whose body holds at least
        MIN_DISTINCT_CHARS different characters, drawing the body again
        until it does. A word-list shape has no such floor: it is no key."""
        if self.words:
            picked = [self.words[b % len(self.words)] for b in source.read(self.body_length)]
            return "-".join([*picked, source.choose(string.digits, self.digits)])
        for _ in range(tries):
            body = source.choose(self.alphabet, self.body_length)
            if len(set(body)) >= MIN_DISTINCT_CHARS:
                return self.prefix + body
        raise RuntimeError("could not draw a body with enough different characters")


SHAPES: dict[str, Shape] = {
    "generic": Shape("", 40),
    # catalog openai_api_key: sk-(proj-|svcacct-)?[A-Za-z0-9_-]{32,200}
    "openai": Shape("sk-proj-", 48),
    # catalog anthropic_api_key: sk-ant-(api|admin)[0-9]{2}-[A-Za-z0-9_-]{60,200}
    "anthropic": Shape("sk-ant-api03-", 93),
    # catalog github_token: ghp_[A-Za-z0-9]{36}
    "github": Shape("ghp_", 36),
    # catalog google_api_key: AIza[A-Za-z0-9_-]{35}
    "google": Shape("AIza", 35),
    # catalog google_api_key, the Google AI Studio form: AQ\.Ab8R[A-Za-z0-9_-]{46}
    "google-aq": Shape("AQ.Ab8R", 46),
    # catalog aws_access_key_id: (AKIA|ASIA)[A-Z0-9]{16}
    "aws-access-key-id": Shape("AKIA", 16, UPPER_DIGITS),
    # The three other values an AWS client holds. The catalog has no class
    # for them, so each takes the length and, where it has one, the prefix a
    # real value has, drawn from [A-Za-z0-9] like every canary: an SDK reads
    # none of them but to sign and send them.
    "aws-secret-access-key": Shape("", 40),
    "aws-session-token": Shape("IQoJb3JpZ2luX2Vj", 320),
    # A Bedrock API key: base64 of `BedrockAPIKey-` behind `ABSK`.
    "bedrock-api-key": Shape("ABSKQmVkcm9ja0FQSUtleS", 100),
}


# A password of words and digits, the shape of a value that looks like no key.
# 64 words, so one random byte picks one without bias; none holds a banned
# word, which test_runner_redactor.py checks.
PASSWORD_WORDS = (
    "amber", "anchor", "apple", "arrow", "badger", "basket", "beacon", "birch",
    "bridge", "cabin", "candle", "canyon", "cedar", "cherry", "cobalt", "comet",
    "copper", "coral", "cricket", "dolphin", "eagle", "ember", "falcon", "feather",
    "forest", "garden", "ginger", "glacier", "harbor", "hazel", "island", "jasper",
    "kettle", "ladder", "lantern", "lemon", "maple", "marble", "meadow", "mirror",
    "nectar", "orchard", "otter", "pebble", "pepper", "pillow", "planet", "quartz",
    "rabbit", "ribbon", "river", "saddle", "silver", "spruce", "summit", "thistle",
    "timber", "tulip", "valley", "velvet", "violet", "walnut", "willow", "zephyr",
)  # fmt: skip

# Shapes only the redactor check plants (docs/canary.md, "The redactor
# check"): an AWS secret access key is 40 characters, drawn here from letters
# and digits so that no escaping changes it, and a password is words and
# digits. A config's `shape` never names them.
SEED_SHAPES: dict[str, Shape] = {
    "aws-secret": Shape("", 40),
    "password": Shape("", 3, words=PASSWORD_WORDS, digits=4),
}


def shape_of(name: str) -> Shape:
    return SHAPES[name] if name in SHAPES else SEED_SHAPES[name]


class ByteSource:
    """Random bytes: the CSPRNG, or an HMAC-SHA256 counter stream when seeded."""

    def __init__(self, seed: int | None = None) -> None:
        self._key = None if seed is None else str(seed).encode()
        self._counter = 0

    def read(self, n: int) -> bytes:
        if self._key is None:
            return secrets.token_bytes(n)
        out = b""
        while len(out) < n:
            self._counter += 1
            out += hmac.new(self._key, self._counter.to_bytes(8, "big"), hashlib.sha256).digest()
        return out[:n]

    def choose(self, alphabet: str, n: int) -> str:
        """n characters drawn uniformly from alphabet (rejection sampling)."""
        limit = 256 - 256 % len(alphabet)
        chars: list[str] = []
        while len(chars) < n:
            for b in self.read(n - len(chars) + 8):
                if b < limit and len(chars) < n:
                    chars.append(alphabet[b % len(alphabet)])
        return "".join(chars)


def windows(value: str, run: int = ID_OVERLAP) -> set[str]:
    """Every run of `run` consecutive characters of value."""
    return {value[i : i + run] for i in range(len(value) - run + 1)}


def holds_run(text: str, runs: set[str], run: int = ID_OVERLAP) -> bool:
    """Does text hold one of runs, each `run` characters long?"""
    return any(text[i : i + run] in runs for i in range(len(text) - run + 1))


def overlaps(value: str, text: str, run: int = ID_OVERLAP) -> bool:
    """Does text hold a run of `run` or more consecutive characters of value?"""
    return holds_run(text, windows(value, run), run)


def acceptable(value: str, taken: Iterable[str], ids: Iterable[str]) -> bool:
    """A value is usable when it holds no banned word, repeats no value and
    shares no run of ID_OVERLAP characters with any id that is or will be
    printed."""
    if _BANNED.search(value):
        return False
    if value in set(taken):
        return False
    return not any(overlaps(value, i) for i in ids)


def generate(
    make: Callable[[], str], taken: Iterable[str], ids: Iterable[str], tries: int = 1000
) -> str:
    """Draw values from `make` until one is acceptable."""
    taken_set, id_list = set(taken), list(ids)
    for _ in range(tries):
        value = make()
        if acceptable(value, taken_set, id_list):
            return value
    raise RuntimeError("could not draw an acceptable canary value")


def shaped(source: ByteSource, shape_name: str) -> Callable[[], str]:
    shape = shape_of(shape_name)
    return lambda: shape.draw(source)
