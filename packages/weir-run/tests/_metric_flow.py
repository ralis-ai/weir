"""A flow instrumented with the OpenTelemetry Python SDK whose metrics come
from two services and three instrumentation libraries, all recording one
histogram name, as a collector batches an agent and its worker into one
export request.

It calls the mock's model API with its canary TOOL_KEY as a bearer token,
then records `http.client.duration` three times: in the `fetch-agent`
service from its `agent` meter, with the key in the data point's
`http.request.header.authorization` attribute, and from its `tools`
meter, with only a path; and in the `fetch-worker` service from its own
`tools` meter, with the key in that attribute again. Both `tools` meters
carry the key in their `tools.auth` scope attribute, and only the
worker's `process.command_line` resource attribute holds it. The flow
encodes each service's metrics as the SDK's OTLP/HTTP exporter does, puts
both services' resources in one protobuf export request, agent first, and
writes to SIDE_FILE as JSON where in that request it put the key: the
positions, in the order the request holds them, of the metrics, of the
resources and of the scopes (resource and scope position) holding it. That
file is the flow's own word for which metric, resource and scope is which.
"""

from __future__ import annotations

import json
import os
import urllib.request

from opentelemetry.exporter.otlp.proto.common.metrics_encoder import encode_metrics
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import (
    ExportMetricsServiceRequest,
)
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.resources import Resource

NAME = "http.client.duration"
HEADER = "http.request.header.authorization"


def post(url: str, body: bytes, headers: dict[str, str]) -> None:
    request = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


def service(name: str, command_line: str) -> tuple[MeterProvider, InMemoryMetricReader]:
    reader = InMemoryMetricReader()
    resource = Resource({"service.name": name, "process.command_line": command_line})
    return MeterProvider(metric_readers=[reader], resource=resource), reader


def encoded(reader: InMemoryMetricReader) -> ExportMetricsServiceRequest:
    data = reader.get_metrics_data()
    assert data is not None
    return encode_metrics(data)


def main() -> None:
    key = os.environ["TOOL_KEY"]
    post(
        os.environ["CANARY_MOCK_URL"] + "/v1/chat/completions",
        b"{}",
        {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )

    scope_auth = {"tools.auth": f"Bearer {key}"}
    agent, agent_reader = service("fetch-agent", "fetch-agent --verbose")
    worker, worker_reader = service("fetch-worker", f"fetch-worker --api-key {key}")
    agent.get_meter("agent").create_histogram(NAME, unit="s").record(
        0.25, {HEADER: f"Bearer {key}"}
    )
    agent.get_meter("tools", attributes=scope_auth).create_histogram(NAME, unit="s").record(
        0.5, {"url.path": "/status"}
    )
    worker.get_meter("tools", attributes=scope_auth).create_histogram(NAME, unit="s").record(
        0.75, {HEADER: f"Bearer {key}"}
    )
    export = encoded(agent_reader)
    export.resource_metrics.extend(encoded(worker_reader).resource_metrics)

    metrics = [m for r in export.resource_metrics for s in r.scope_metrics for m in s.metrics]
    resources = list(export.resource_metrics)
    side = {
        "metrics": [i for i, metric in enumerate(metrics) if key in str(metric)],
        "resources": [i for i, r in enumerate(resources) if key in str(r.resource)],
        "scopes": [
            [i, j]
            for i, r in enumerate(resources)
            for j, s in enumerate(r.scope_metrics)
            if key in str(s.scope)
        ],
    }
    with open(os.environ["SIDE_FILE"], "w", encoding="utf-8") as file:
        json.dump(side, file)
    post(
        os.environ["OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"],
        export.SerializeToString(),
        {"Content-Type": "application/x-protobuf"},
    )


if __name__ == "__main__":
    main()
