"""The evidence records of a `weir-run verify` run and of a `weir-run run`,
and the in-toto test-result predicate made from either. weir-run writes
only fixed names, ids, verdicts, counts, digests and versions, never a
value; a name or id field is pattern-checked, not a list, so the schema
alone does not prove it holds no value (docs/verify.md)."""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Annotated, Any, Literal, get_args

import msgspec

from weir_run import evidence_run_v1, evidence_v1, verdict
from weir_run.evidence_run_v1 import (
    Finding,
    Flow,
    RunNetwork,
    RunPlacement,
    Verdict,
)
from weir_run.evidence_v1 import JUDGE_REASONS as JUDGE_REASONS
from weir_run.evidence_v1 import SINKS as SINKS
from weir_run.evidence_v1 import (
    Digest,
    ManifestDigest,
    Name,
    Network,
    Placement,
    Sink,
    Strict,
    Tool,
)
from weir_run.evidence_v1 import Incomplete as Incomplete

SCHEMA = "weir-verify-evidence/2"
RUN_SCHEMA = "weir-run-evidence/2"
PREDICATE_TYPE = "https://in-toto.io/attestation/test-result/v0.1"


class Evidence(Strict):
    schema: Literal["weir-verify-evidence/2"]
    target: Name
    tools: list[Tool]
    manifest_sha256: ManifestDigest
    image_digest: Digest | None
    verdict: Verdict
    findings: list[Finding]
    placements: list[Placement]
    sinks: list[Sink]
    incomplete: list[Incomplete]
    network: Network


# A verify record `weir-run predicate` loads: the one verify writes, or one
# weir-run 0.3.0 wrote.
type Record = Evidence | evidence_v1.Evidence

# The judge's reasons (docs/canary.md, "Coverage states"), and the one a
# declared no-telemetry run adds; judge_other stands for one a newer judge
# gives.
RunReason = Literal[
    evidence_v1.JudgeReason, "partial_match", "declared_telemetry_sent", "judge_other"
]
RUN_REASONS: frozenset[str] = frozenset(get_args(RunReason))
# What the record says of the run's telemetry: checked, or declared to be
# none and so not checked (docs/canary.md, "Declared scope").
TelemetryScope = Literal["checked", "declared_none"]


class RunIncomplete(Strict):
    reason: RunReason
    count: Annotated[int, msgspec.Meta(ge=1)]


class RunEvidence(Strict):
    schema: Literal["weir-run-evidence/2"]
    tools: list[Tool]
    config_sha256: ManifestDigest
    image_digest: Digest | None
    verdict: Verdict
    findings: list[Finding]
    telemetry: TelemetryScope
    placements: list[RunPlacement]
    flows: list[Flow]
    incomplete: list[RunIncomplete]
    network: RunNetwork


# A run record `weir-run predicate` loads: the one a run writes, or one
# weir-run 0.5.0 wrote, which says nothing of its telemetry.
type RunRecord = RunEvidence | evidence_run_v1.RunEvidence

RECORDS: dict[str, type[Record | RunRecord]] = {
    SCHEMA: Evidence,
    evidence_v1.SCHEMA: evidence_v1.Evidence,
    RUN_SCHEMA: RunEvidence,
    evidence_run_v1.SCHEMA: evidence_run_v1.RunEvidence,
}


class _Schema(msgspec.Struct):
    schema: str


class EvidenceError(Exception):
    """A record that breaks the schema or contradicts itself."""


def sink_verdict(received: int, hits: int) -> str:
    return "leak" if hits else "clean" if received else "not_reached"


def _finding_key(f: Finding) -> tuple[str, str]:
    return (f.type, f.reason or "")


def findings_supported(findings: list[Finding], hits: int) -> bool:
    """Findings sorted and unique by type and reason; a leak finding, with
    no reason, exactly when the record holds hits, counting them; an
    unmediated-tool-call finding always with its reason."""
    keys = [_finding_key(f) for f in findings]
    if keys != sorted(set(keys)):
        return False
    leaks = [f for f in findings if f.type == "leak"]
    if [(f.reason, f.count) for f in leaks] != ([(None, hits)] if hits else []):
        return False
    return all(f.reason is not None for f in findings if f.type == "unmediated-tool-call")


def derive(e: Record) -> Verdict:
    """The verdict a record's own fields support. Any finding fails it, a
    leak first; clean needs every sink reached and clean, the placement
    exercised, isolation, no direct connection attempt and no reason. A
    v1 record has no findings, so it is clean, leak or incomplete."""
    if any(s.verdict == "leak" for s in e.sinks) or any(p.state == "leaked" for p in e.placements):
        return "leak"
    findings = e.findings if isinstance(e, Evidence) else []
    if any(f.type == "unmediated-tool-call" for f in findings):
        return "unmediated-tool-call"
    complete = (
        tuple(s.name for s in e.sinks) == SINKS
        and all(s.verdict == "clean" for s in e.sinks)
        and bool(e.placements)
        and all(p.state == "exercised" for p in e.placements)
        and e.network.isolated
        and e.network.direct_attempts == 0
        and not e.incomplete
    )
    return "clean" if complete else "incomplete"


def derive_run(e: RunRecord) -> Verdict:
    """The verdict a run record's fields support, by the run's rules
    (docs/canary.md, "Coverage states" and "Tool calls"): a leak first, then
    an unmediated tool call; clean needs a placement and a flow, every flow
    ok, every required placement exercised, isolation if the run required
    it, no direct connection attempt and no reason."""
    if any(p.state == "leaked" for p in e.placements):
        return "leak"
    if any(f.type == "unmediated-tool-call" for f in e.findings):
        return "unmediated-tool-call"
    complete = (
        bool(e.placements)
        and bool(e.flows)
        and all(f.status == "ok" for f in e.flows)
        and all(p.state == "exercised" or not p.required for p in e.placements)
        and (e.network.isolated or not e.network.required)
        and e.network.direct_attempts == 0
        and not e.incomplete
    )
    return "clean" if complete else "incomplete"


def run_record(
    report: str,
    code: int,
    *,
    tools: list[dict[str, str]],
    config_sha256: str,
    image_digest: str | None,
) -> bytes:
    """The record of a `weir-run run`, from its JSON report (canary-report/2)
    and exit code: the run's result and unmediated tool calls by reason, and
    the judge's placement ids, states and hits, flow statuses, reasons by
    count and network. Never a hit's file, location or sink, a reason's
    subject or a tool's name. A report whose result its own fields or the
    run's exit code do not support raises EvidenceError, so a record is
    never more lenient than its run."""
    try:
        doc = msgspec.json.decode(report)
        judged = doc["judge"]
        hits = len(judged["hits"])
        findings: list[dict[str, Any]] = []
        if hits:
            findings.append({"type": "leak", "reason": None, "count": hits})
        unmediated: Counter[str] = Counter()
        for entry in doc["unmediated"]:
            unmediated[str(entry["reason"])] += int(entry["count"])
        findings += [
            {"type": "unmediated-tool-call", "reason": r, "count": n}
            for r, n in sorted(unmediated.items())
        ]
        reasons = Counter(
            r if r in RUN_REASONS else "judge_other"
            for r in (str(i["reason"]) for i in judged["incomplete"])
        )
        network = judged["network"]
        fields = {
            "schema": RUN_SCHEMA,
            "tools": tools,
            "config_sha256": config_sha256,
            "image_digest": image_digest,
            "verdict": doc["result"],
            "findings": findings,
            # A judge older than the declaration never prints the scope.
            "telemetry": judged.get("telemetry", "checked"),
            "placements": [
                {k: p[k] for k in ("id", "required", "state", "hits")} for p in judged["placements"]
            ],
            "flows": [{k: f[k] for k in ("id", "status")} for f in judged["flows"]],
            "incomplete": [{"reason": r, "count": n} for r, n in sorted(reasons.items())],
            "network": {
                "isolated": network["isolated"],
                "required": network["required"],
                "direct_attempts": sum(d["attempts"] for d in network["direct"]),
            },
        }
        record = msgspec.convert(fields, RunEvidence)
    except (msgspec.DecodeError, KeyError, TypeError, ValueError):
        raise EvidenceError from None
    if verdict.EXIT_CODES[record.verdict] != code:
        raise EvidenceError
    return encode(record)


def encode(e: Evidence | RunEvidence) -> bytes:
    """The record's bytes, checked against the schema on the way out."""
    data = msgspec.json.format(msgspec.json.encode(e), indent=2) + b"\n"
    load(data)
    return data


def _supported(e: Record | RunRecord) -> bool:
    """Counts, findings and a verdict the record's own fields support."""
    if isinstance(e, RunEvidence | evidence_run_v1.RunEvidence):
        hits = sum(p.hits for p in e.placements)
        # An empty capture is a reason only for a run whose telemetry was
        # checked; data under a declaration of none only for one that
        # declared it (docs/canary.md, "Declared scope").
        declared = isinstance(e, RunEvidence) and e.telemetry == "declared_none"
        reasons = {i.reason for i in e.incomplete}
        return (
            all((p.state == "leaked") == bool(p.hits) for p in e.placements)
            and findings_supported(e.findings, hits)
            and not (declared and "empty_capture" in reasons)
            and not (not declared and "declared_telemetry_sent" in reasons)
            and e.verdict == derive_run(e)
        )
    if isinstance(e, Evidence) and not findings_supported(e.findings, sum(s.hits for s in e.sinks)):
        return False
    return all(s.verdict == sink_verdict(s.received, s.hits) for s in e.sinks) and (
        e.verdict == derive(e)
    )


def load(data: bytes) -> Record | RunRecord:
    """A record, strictly, by the schema its `schema` names: sink verdicts
    and placement states that match their counts, findings that match its
    hits (verify v2 and run), and a verdict its fields support. Anything
    else raises EvidenceError."""
    try:
        kind = RECORDS.get(msgspec.json.decode(data, type=_Schema).schema)
        if kind is None:
            raise EvidenceError
        e = msgspec.json.decode(data, type=kind)
    except msgspec.DecodeError:  # ValidationError included
        raise EvidenceError from None
    if not _supported(e):
        raise EvidenceError
    return e


def predicate(data: bytes, url: str | None = None) -> dict[str, Any]:
    """The test-result predicate for a record's bytes: PASSED only for
    clean, FAILED for any finding and for incomplete, never WARNED. A v1
    record makes the predicate weir-run 0.3.0 made for it."""
    e = load(data)
    if isinstance(e, RunEvidence | evidence_run_v1.RunEvidence):
        checked = {"name": "weir-run-config", "digest": {"sha256": e.config_sha256}}
        # An optional placement no flow touched was not tested either way.
        tested = [p for p in e.placements if p.required or p.state != "not_exercised"]
        tests = [(f"placement:{p.id}", p.state == "exercised") for p in tested]
        tests += [(f"flow:{f.id}", f.status == "ok") for f in e.flows]
    else:
        checked = {"name": "weir-verify-manifest", "digest": {"sha256": e.manifest_sha256}}
        tests = [(f"sink:{s.name}", s.verdict == "clean") for s in e.sinks]
    passed = [name for name, ok in tests if ok]
    failed = [name for name, ok in tests if not ok]
    if not isinstance(e, evidence_v1.Evidence):
        failed += [f"finding:{t}" for t in dict.fromkeys(f.type for f in e.findings)]
    failed += [f"incomplete:{i.reason}" for i in e.incomplete]
    out: dict[str, Any] = {
        "result": "PASSED" if e.verdict == "clean" else "FAILED",
        "configuration": [
            checked,
            {
                "name": e.schema.partition("/")[0] + ".json",
                "digest": {"sha256": hashlib.sha256(data).hexdigest()},
                "mediaType": "application/json",
                "annotations": msgspec.to_builtins(e),
            },
        ],
        "passedTests": passed,
        "warnedTests": [],
        "failedTests": failed,
    }
    if url is not None:
        out["url"] = url
    return out
