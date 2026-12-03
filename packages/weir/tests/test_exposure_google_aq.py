"""Google AI Studio issues Gemini API keys in a second form beside `AIza`:
`AQ.`, a fixed marker `Ab8R`, then 46 characters of `[A-Za-z0-9_-]`, 53 in
all. The scan reports one as `google_api_key` wherever it reads text, and
prints no 6 characters of it. Every key here is synthetic, built below."""

import json
import string
from pathlib import Path

import pytest
from click.testing import CliRunner

from weir.adapters.otel import decode_input
from weir.adapters.otel.exposure import scan_surface
from weir.catalog import DEFAULT_CATALOG, is_verbatim_eligible
from weir.cli.main import main
from weir.exposure import classify_exposure

_HEAD = "AQ.Ab8R"
_ALPHABET = string.ascii_letters + string.digits + "_-"


def _key(length: int = 46, head: str = _HEAD, step: int = 7) -> str:
    """A synthetic key: `head`, then `length` characters walked through the
    key alphabet, so the body is varied and holds no placeholder word."""
    return head + "".join(_ALPHABET[(i * step + 3) % len(_ALPHABET)] for i in range(length))


_KEY = _key()
_LEGACY = "AIza" + _key(35, head="")


def _attr(key: str, value: str) -> dict:
    return {"key": key, "value": {"stringValue": value}}


def _spans(text: str) -> dict:
    span = {"spanId": "aa" * 8, "name": "agent", "attributes": [_attr("acme.call", text)]}
    return {"resourceSpans": [{"scopeSpans": [{"scope": {"name": "s"}, "spans": [span]}]}]}


def _logs(text: str) -> dict:
    record = {"body": {"stringValue": text}}
    return {"resourceLogs": [{"scopeLogs": [{"scope": {"name": "s"}, "logRecords": [record]}]}]}


def _hits(document: dict) -> list:
    surface = scan_surface(decode_input(json.dumps(document).encode()))
    return classify_exposure(surface, DEFAULT_CATALOG).hits


_PLACES = {
    "bare in a span attribute": lambda k: _spans(k),
    "in a log body": lambda k: _logs(f"calling the model with {k} now"),
    "inside a URL": lambda k: _spans(f"GET https://api.example/v1/models?key={k}&alt=sse"),
    "in a key=value assignment": lambda k: _spans(f"GEMINI_API_KEY={k} MODEL=x"),
    "after an escaped line break": lambda k: _spans(json.dumps({"content": f"keys\n{k}\n"})),
    # A leading hyphen is a separator, not part of a longer token, as for AIza.
    "after a hyphen": lambda k: _spans(f"x-{k}"),
}


@pytest.mark.parametrize("key", [_KEY, _LEGACY], ids=["AQ.", "AIza"])
@pytest.mark.parametrize("place", sorted(_PLACES))
def test_a_google_key_is_one_eligible_hit_wherever_it_is(place: str, key: str) -> None:
    (hit,) = _hits(_PLACES[place](key))
    assert (hit.source_class, hit.eligible, hit.value_len) == ("google_api_key", True, len(key))
    # The display head is the class's literal, never the AQ. form's marker.
    assert hit.prefix in ("AIza", "AQ.") and key.startswith(hit.prefix)
    assert hit.last4 == key[-4:]


@pytest.mark.parametrize(
    "value",
    [
        _key(45),  # one character short
        _key(47),  # one character long
        _key(head="AQ.Ab8S"),  # another marker
        _key(head="AQ.ab8R"),  # the marker in another letter case
        _key(head="AQ:Ab8R"),  # not the dot
        "x" + _KEY,  # glued after a word character
        _KEY + "-x",  # the start of a longer token
    ],
)
def test_a_near_miss_of_the_aq_form_is_no_hit(value: str) -> None:
    assert _hits(_spans(f"value {value} end")) == []
    # The class's floor refuses it too, not only the pattern that finds it.
    (spec,) = [s for s in DEFAULT_CATALOG.sources if s.name == "google_api_key"]
    assert not is_verbatim_eligible(value, spec)


@pytest.mark.parametrize(
    "value",
    [
        _HEAD + "FAKE" + _key(42, head=""),  # a placeholder word before a varied body
        _HEAD + "FAKE" * 11 + "AB",  # a repeated placeholder word
        _HEAD + "0" * 46,  # zeroed
        _HEAD + "cdefg" * 9 + "c",  # 5 different characters after the marker
    ],
)
def test_a_placeholder_in_the_aq_form_is_not_eligible(value: str) -> None:
    (hit,) = _hits(_spans(value))
    assert (hit.source_class, hit.eligible) == ("google_api_key", False)


@pytest.mark.parametrize("key", [_KEY, _LEGACY], ids=["AQ.", "AIza"])
def test_weir_scan_fails_on_the_key_and_prints_no_six_characters_of_it(key: str) -> None:
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("export.json").write_text(json.dumps(_logs(f"key {key}")), encoding="utf-8")
        result = runner.invoke(main, ["scan", "export.json"])
    assert result.exit_code == 1, result.output
    assert "google_api_key" in result.output
    runs = {key[i : i + 6] for i in range(len(key) - 5)}
    assert not [run for run in runs if run in result.output], result.output
