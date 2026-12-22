"""A flow that sends no telemetry, for the declared no-telemetry tests.

It calls the mock's model API with its canary APP_KEY as a bearer token and
prints one clean line, then MODE changes what else it does: `no-model`
skips the model call, `leak-console` prints the canary, `leak-request`
puts it in the model request's query (not a credential field),
`leak-unmocked` sends it in the query of a request to a path the mock has no
endpoint for (a sink other than the model), `crash`
exits 5, `span` exports one clean span over OTLP/JSON, `span-leak` exports
one whose name holds the canary.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request


def post(url: str, body: bytes, headers: dict[str, str]) -> None:
    request = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


def main() -> None:
    key = os.environ["APP_KEY"]
    mode = os.environ.get("MODE", "")
    if mode != "no-model":
        query = f"?debug={key}" if mode == "leak-request" else ""
        post(
            os.environ["CANARY_MOCK_URL"] + "/v1/chat/completions" + query,
            b"{}",
            {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        )
    if mode == "leak-unmocked":
        try:
            urllib.request.urlopen(
                os.environ["CANARY_MOCK_URL"] + f"/elsewhere?k={key}", timeout=10
            )
        except urllib.error.HTTPError as unmocked:
            unmocked.close()
    print("agent done")
    if mode == "leak-console":
        print("debug key", key)
    if mode in ("span", "span-leak"):
        name = f"span {key}" if mode == "span-leak" else "clean span"
        doc = {"resourceSpans": [{"scopeSpans": [{"spans": [{"name": name}]}]}]}
        post(
            os.environ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"],
            json.dumps(doc).encode(),
            {"Content-Type": "application/json"},
        )
    if mode == "crash":
        sys.exit(5)


if __name__ == "__main__":
    main()
