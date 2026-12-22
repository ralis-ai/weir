"""weir-run-evidence/1, the run record weir-run 0.5.0 wrote, and the parts
of it weir-run-evidence/2 keeps (docs/verify.md). `weir-run predicate` still
loads a v1 record; its JSON Schema artifact is generated from `RunEvidence`
here and never changes."""

from __future__ import annotations

from typing import Annotated, Literal, get_args

import msgspec

from weir_run import evidence_v1
from weir_run.evidence_v1 import (
    Count,
    Digest,
    ManifestDigest,
    Strict,
    Tool,
)
from weir_run.spec import ID_RE

SCHEMA = "weir-run-evidence/1"
# What fails a run (docs/canary.md, "Coverage states"), and why a tool call
# was unmediated (docs/canary.md, "Tool calls").
FindingType = Literal["leak", "unmediated-tool-call"]
FindingReason = Literal["not_issued", "tool_mismatch"]
Verdict = Literal["clean", "leak", "unmediated-tool-call", "incomplete"]


class Finding(Strict):
    """One finding type, with its reason for an unmediated tool call (null
    for a leak), and how many: hits for a leak, tool calls otherwise."""

    type: FindingType
    reason: FindingReason | None
    count: Annotated[int, msgspec.Meta(ge=1)]


# A placement or flow id, by the ledger's id rule (docs/canary.md), which
# also keeps every value out of it.
Id = Annotated[str, msgspec.Meta(pattern=f"^{ID_RE.pattern}$")]
# The judge's reasons (docs/canary.md, "Coverage states"); judge_other
# stands for one a newer judge gives.
RunReason = Literal[evidence_v1.JudgeReason, "partial_match", "judge_other"]
RUN_REASONS: frozenset[str] = frozenset(get_args(RunReason))


class RunPlacement(Strict):
    id: Id
    required: bool
    state: Literal["leaked", "exercised", "not_exercised"]
    hits: Count


class Flow(Strict):
    id: Id
    status: Literal["ok", "failed", "timeout", "skipped"]


class RunIncomplete(Strict):
    reason: RunReason
    count: Annotated[int, msgspec.Meta(ge=1)]


class RunNetwork(Strict):
    isolated: bool
    required: bool
    direct_attempts: Count


class RunEvidence(Strict):
    schema: Literal["weir-run-evidence/1"]
    tools: list[Tool]
    config_sha256: ManifestDigest
    image_digest: Digest | None
    verdict: Verdict
    findings: list[Finding]
    placements: list[RunPlacement]
    flows: list[Flow]
    incomplete: list[RunIncomplete]
    network: RunNetwork
