"""A flow instrumented with the OpenTelemetry Python SDK that records one
tool's spans under one name, as an agent that calls the same tool more
than once does.

It calls the mock's model API with its canary TOOL_KEY as a bearer token,
then ends three spans named `execute_tool fetch`: one from the `agent`
tracer and two from the `tools` tracer. The first and the third record
the key in their `http.request.header.authorization` attribute; the
second records only a path. The SDK draws every trace and span id at
random, and the flow exports the three spans as the SDK's OTLP/HTTP
exporter does, in one protobuf export request: one resource, one scope per
tracer, in the order the spans ended. It writes the span ids of that
request, in the order it holds them, to SIDE_FILE as JSON: the flow's own
word for which span holds which id.
"""

from __future__ import annotations

import json
import os
import urllib.request

from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

NAME = "execute_tool fetch"
HEADER = "http.request.header.authorization"


def post(url: str, body: bytes, headers: dict[str, str]) -> None:
    request = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


def main() -> None:
    key = os.environ["TOOL_KEY"]
    post(
        os.environ["CANARY_MOCK_URL"] + "/v1/chat/completions",
        b"{}",
        {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )

    finished = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource({"service.name": "fetch-agent"}))
    provider.add_span_processor(SimpleSpanProcessor(finished))
    agent, tools = provider.get_tracer("agent"), provider.get_tracer("tools")
    with agent.start_as_current_span(NAME) as span:
        span.set_attribute(HEADER, f"Bearer {key}")
    with tools.start_as_current_span(NAME) as span:
        span.set_attribute("url.path", "/status")
    with tools.start_as_current_span(NAME) as span:
        span.set_attribute(HEADER, f"Bearer {key}")
    export = encode_spans(finished.get_finished_spans())
    ids = [
        span.span_id.hex()
        for resource in export.resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]
    with open(os.environ["SIDE_FILE"], "w", encoding="utf-8") as side:
        json.dump({"span_ids": ids}, side)
    post(
        os.environ["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"],
        export.SerializeToString(),
        {"Content-Type": "application/x-protobuf"},
    )


if __name__ == "__main__":
    main()
