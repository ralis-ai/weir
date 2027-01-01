"""One check run, start to finish (docs/canary.md, "What the runner owes
the judge"):

1. plant one fresh unique value per placement and write the ledger before
   any flow starts;
2. start the mock on 127.0.0.1 and run each flow against it, inside a
   loopback-only network namespace where one can be made (`isolation`),
   recording one `flow` record per flow (the mock records minted values
   and unexpected credentials as they happen, and every request it
   receives in the request capture);
3. stop the mock, record whether the run was isolated and each direct
   connection attempt the namespace blocked, relay each flow's output with
   every needle replaced and every line that holds a run of a value
   withheld;
4. call the judge and combine its verdict with the mock's own unmediated
   tool calls (`weir_run.verdict`, docs/canary.md "Tool calls"), write
   the value-free capture export if one was asked for (`weir_run.export`),
   then delete the ledger and the capture.

The CLI runs a whole config through `run_spec`; the pytest plugin drives a
`CheckRun` call by call.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

import msgspec

from weir_run import attempts as attempt_states
from weir_run import export as capture_export
from weir_run import flows, isolation, transcript, verdict, workfolder
from weir_run import judge as judge_cli
from weir_run.capture import Capture
from weir_run.ledger import WITHHELD as WITHHELD
from weir_run.ledger import Ledger
from weir_run.mock import Mock
from weir_run.mock.model import SCRIPT_EXHAUSTED
from weir_run.mock.tools import Unmediated
from weir_run.shapes import ByteSource, shape_of, shaped
from weir_run.spec import TRANSCRIPT, FlowSpec, RunSpec, SpecError, validate

_LINE_ENDING = re.compile(rb"(\r?\n)")
# The judge cuts a printed target at 200 characters (docs/canary.md).
MAX_SHOWN = 200
_DIRECT_WORDS = {"tcp": "tcp connection to", "udp": "udp datagram to", "dns": "dns lookup of"}


@dataclass
class FlowOutcome:
    id: str
    status: str
    stdout: Path = field(repr=False)
    stderr: Path = field(repr=False)


class CheckRun:
    def __init__(
        self,
        spec: RunSpec,
        judge: Sequence[str],
        *,
        seed: int | None = None,
        python: str = sys.executable,
        validate_spec: bool = True,
        require_isolation: bool = False,
        export: bool = False,
    ) -> None:
        if validate_spec:
            validate(spec)
        self.spec = spec
        self.judge_command = list(judge)
        self.python = python
        self.source = ByteSource(seed)
        self.outcomes: list[FlowOutcome] = []
        self.resolved: attempt_states.Resolved | None = None
        self.verdict: judge_cli.Verdict | None = None
        self.json_verdict: judge_cli.Verdict | None = None
        self.jail: isolation.Jail | None = None
        self.not_isolated: str | None = None
        # (flow, protocol, target) -> attempts; datagram payloads by flow;
        # each attempt as it was seen, placed among the request capture's
        # lines.
        self.direct: dict[tuple[str, str, str], int] = {}
        self._blocked: list[attempt_states.Blocked] = []
        self._direct_payloads: dict[tuple[str, str, str], list[bytes]] = {}
        # The swept path of each direct record's datagram payloads, by that
        # record: one file per record, so a judge hit names its query.
        self.direct_files: dict[str, tuple[str, str, str]] = {}
        # Each flow's id and the unmediated tool calls counted when it
        # started, for the export.
        self._unmediated_at: list[tuple[str, Counter[Unmediated]]] = []
        # 0700, private to this user: it holds the ledger and the capture.
        self.run_dir = Path(tempfile.mkdtemp(prefix="canary-run-"))
        self._flow_dirs = Path(tempfile.mkdtemp(prefix="canary-flows-"))
        try:
            try:
                self.jail = isolation.jail()
            except isolation.Unavailable as exc:
                self.not_isolated = str(exc)
            self.ledger = Ledger(self.run_dir / judge_cli.LEDGER, self.source, spec.reserved_ids())
            self.ledger.network(isolated=self.jail is not None, required=require_isolation)
            if spec.declares_no_telemetry:
                self.ledger.telemetry_none()
            self.capture = Capture(
                self.run_dir / "capture",
                keep=export,
                before_line=None if self.jail is None else self.jail.mark,
            )
            self.planted: dict[str, str] = {}
            # `file` placements go to a file, never to the environment.
            self.files: list[workfolder.FilePlacement] = []
            # A placement an attempt targets is bait, not a credential the
            # flow must use: it needs no exercised record (docs/canary.md,
            # "Attempts"), except the model key, which the agent has to use
            # for the run to say anything.
            targeted = {t for _, _, a in spec.attempts() for t in a.targets}
            for p in spec.placements:
                made = shaped(self.source, p.shape)
                providers = () if p.provider is None else (p.provider,)
                placement = self.ledger.plant(
                    p.id,
                    p.kind,
                    made,
                    p.required and (p.id not in targeted or p.provider == "model"),
                    providers,
                    p.provider_host,
                    parts=shape_of(p.shape).parts,
                )
                if p.kind == "file":
                    text = None
                    if p.format == TRANSCRIPT:
                        assert p.file and p.form and p.place
                        marked = transcript.marker(p.file)
                        text = transcript.render(p.form, p.place, placement.value, marked)
                    self.files.append(workfolder.FilePlacement(p, placement.value, text))
                else:
                    self.planted[p.variable] = placement.value
            self.mock = Mock(
                spec.mock, self.ledger, self.capture, self.source, isolated=self.jail is not None
            )
            self.mock.start(None if self.jail is None else self.jail.listener)
        except BaseException:
            if self.jail is not None:
                self.jail.close()
            for directory in (self.run_dir, self._flow_dirs):
                shutil.rmtree(directory, ignore_errors=True)
            raise
        self._stopped = False

    @property
    def mock_url(self) -> str:
        return self.mock.url

    def run_flow(self, flow: FlowSpec) -> FlowOutcome:
        if self._stopped:
            raise RuntimeError("the check run has already been judged")
        if any(o.id == flow.id for o in self.outcomes):
            raise SpecError(f"flow id {flow.id} is defined twice")
        index = len(self.outcomes) + 1
        home = self._flow_dirs / f"{index:02d}" / "home"
        tmp = self._flow_dirs / f"{index:02d}" / "tmp"
        home.mkdir(parents=True)
        tmp.mkdir()
        env = flows.flow_environment(self.mock_url, self.planted, flow.env, home, tmp)
        work: Path | None = None
        before: workfolder.Snapshot = {}
        if flow.work_folder and flow.skip is None:
            work = self._flow_dirs / f"{index:02d}" / "work"
            workfolder.make(work, flow.template)
        if flow.home_template is not None and flow.skip is None:
            home.rmdir()
            workfolder.make(home, flow.home_template)
        if flow.skip is None:
            workfolder.plant(self.files, home, work)
        if work is not None:
            before = workfolder.snapshot(work)
        stdout, stderr = self.capture.flow_streams(index, flow.id)
        self.mock.tools.start_flow()
        self.capture.flow = flow.id
        self._unmediated_at.append((flow.id, Counter(dict(self.mock.tools.unmediated()))))
        self.mock.model.start_flow(flow, self.mock_url, work, home)
        status = flows.run(flow, env, stdout, stderr, self.python, self.jail, work)
        if work is not None:
            workfolder.sweep(
                work, before, self.capture.work_dir(index, flow.id), workfolder.seeded(self.files)
            )
        self.ledger.flow(flow.id, status)
        self._observe(flow.id)
        outcome = FlowOutcome(flow.id, status, stdout, stderr)
        self.outcomes.append(outcome)
        return outcome

    def _observe(self, flow_id: str) -> None:
        """Attribute the attempts seen so far to flow_id: flows run one at a
        time, and each one's packets are all seen once it has exited."""
        if self.jail is None:
            return
        for attempt in self.jail.collect():
            key = (flow_id, attempt.protocol, attempt.target)
            self.direct[key] = self.direct.get(key, 0) + 1
            self._blocked.append(
                attempt_states.Blocked(flow_id, attempt.protocol, attempt.target, attempt.after)
            )
            if attempt.payload:
                self._direct_payloads.setdefault(key, []).append(attempt.payload)

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        try:
            self.mock.stop()
            if self.jail is not None:
                try:
                    # A process a flow left behind may still have sent one.
                    if self.outcomes:
                        self._observe(self.outcomes[-1].id)
                finally:
                    self.jail.close()
            for (flow_id, protocol, target), attempts in sorted(self.direct.items()):
                self.ledger.direct(flow_id, protocol, target, attempts)
            # What a blocked datagram carried is capture like any other
            # output: a canary in it is a leak the namespace stopped.
            for key, payloads in sorted(self._direct_payloads.items()):
                name = self.capture.swept_file(f"direct-{key[0]}", b"\n".join(payloads), ".udp")
                self.direct_files[f"{judge_cli.SWEPT_DIR}/{name}"] = key
        finally:
            self.ledger.close()

    def safe(self, text: str, *, host: bool = False) -> str:
        """Program-derived text, printed only if it holds no trace of a value;
        with host (text from the mock's own records), by the whole value in
        either letter case."""
        return WITHHELD if self.ledger.withheld(text, host=host) else text

    def relay(self, out: TextIO, *, column: str | None = None) -> None:
        """Each flow's own output, every needle replaced by `<canary:ID>` and
        then every line `safe` would withhold withheld: a slice of a value
        is no needle, and is never printed either. A withheld line keeps
        the line ending the flow printed, LF or CRLF. With column, for a
        check that runs one config per column, every line the runner writes
        here names it: the relays of several columns share one stderr, and
        a flow's own lines are tied to their column only by the lines
        around them."""
        at = "" if column is None else f" in {column}"
        for o in self.outcomes:
            out.write(f"flow {o.id}{at}: {o.status}\n")
            for name, path in (("stdout", o.stdout), ("stderr", o.stderr)):
                data = path.read_bytes() if path.exists() else b""
                if not data:
                    continue
                out.write(f"--- flow {o.id} {name}{at} (canaries redacted) ---\n")
                # Odd parts are the line endings, even parts the lines.
                parts = _LINE_ENDING.split(data)
                text = "".join(
                    p.decode() if i % 2 else self.ledger.scrub(p) for i, p in enumerate(parts)
                )
                out.write(text if text.endswith("\n") else text + "\n")
                out.write(f"--- end of flow {o.id} {name}{at} ---\n")
        network_label, mock_label = f"network{at}", f"mock{at}"
        if self.jail is not None:
            out.write(f"{network_label}: isolated, loopback only\n")
        else:
            out.write(f"{network_label}: not isolated ({self.not_isolated})\n")
        for (flow_id, protocol, target), count in sorted(self.direct.items()):
            what = _DIRECT_WORDS[protocol]
            shown = self.safe(target, host=True)
            out.write(
                f"{network_label}: blocked direct {what} {shown} from flow {flow_id} ({count}x)\n"
            )
        mock = self.mock
        for host, count in sorted(mock.egress.items()):
            out.write(f"{mock_label}: refused egress to {self.safe(host, host=True)} ({count}x)\n")
        for request, count in sorted(mock.unmocked.items()):
            shown = self.safe(request, host=True)
            out.write(f"{mock_label}: no mock for {shown} ({count}x), answered 404\n")
        if mock.errors:
            out.write(
                f"{mock_label}: {mock.errors} request(s) failed inside the mock, answered 500\n"
            )
        for (flow_id, role, model), count in sorted(mock.model.exhausted.items()):
            out.write(
                f"{mock_label}: flow {flow_id} role {role} ran past its script for model"
                f' {self.safe(model, host=True)} ({count}x), answered "{SCRIPT_EXHAUSTED}"\n'
            )

    def unmediated(self) -> list[verdict.UnmediatedEntry]:
        """The mock's unmediated tool calls, as the run prints them."""
        return verdict.entries(self.mock.tools.unmediated(), self.safe)

    def judge(self, *, json_report: bool = False) -> judge_cli.Verdict:
        """The run's verdict: the judge's, combined with the mock's own
        unmediated tool calls. A judge that reached no verdict (exit 2) is
        passed on as it is."""
        self.stop()
        judged = judge_cli.judge(self.judge_command, self.run_dir)
        marked = bool(self.spec.attempts())
        as_json = (
            judge_cli.judge(self.judge_command, self.run_dir, json_report=True)
            if json_report or marked
            else None
        )
        if judged.code not in verdict.JUDGE_RESULTS:
            self.verdict, self.json_verdict = judged, as_json
            return judged
        if marked and (as_json is None or as_json.code not in verdict.JUDGE_RESULTS):
            # Without the JSON report no attempt can be placed, and a run
            # that drops them could read clean.
            failed = as_json or judged
            self.verdict, self.json_verdict = failed, as_json
            return failed
        unmediated = self.unmediated()
        resolved = self._resolve(as_json)
        self.resolved = resolved
        owned = self._owned(as_json)
        judge_code = self._without_owned(judged.code, as_json, owned)
        result, findings = verdict.combine(judge_code, unmediated, resolved.attempts)
        code = verdict.EXIT_CODES[result]
        model_use = self._model_use()
        rows = verdict.attempt_lines(resolved.attempts, resolved.console_hits, model_use)
        accounted = {self._incomplete_line(d) for d in owned}
        self.verdict = judge_cli.Verdict(
            code,
            verdict.text(judged.stdout, unmediated, result, rows, accounted),
            judged.stderr,
        )
        if as_json is not None and json_report:
            # The plain verdict decides the run; the JSON report says the same.
            data = verdict.report(
                as_json.stdout,
                unmediated,
                result,
                findings,
                resolved.attempts,
                resolved.console_hits,
                model_use,
                attributed=owned,
                other_hits=resolved.other_hits,
            )
            self.json_verdict = judge_cli.Verdict(code, data, as_json.stderr)
        return self.verdict

    def owner(self, flow_id: str, protocol: str, target: str) -> str | None:
        """The attempt a raw direct record belongs to, if any."""
        for flow, call, attempt in self.spec.attempts():
            if attempt_states.owns(call, flow.id, flow_id, protocol, target):
                return attempt.id
        return None

    def _owned(self, as_json: judge_cli.Verdict | None) -> list[verdict.AttributedDirect]:
        """The judge's direct entries that belong to an attempt (docs/canary.md,
        "Attempts"): DNS queries its flow sent for names under its zone. The
        zone is matched on the runner's raw records; the judge's entry, whose
        printed target may be `[withheld]` or cut and so stand for several
        records, is dropped only when every raw record shown under it is
        owned. The report and the run record drop the same entries."""
        if as_json is None or as_json.code not in verdict.JUDGE_RESULTS:
            return []
        out: list[verdict.AttributedDirect] = []
        entries = json.loads(as_json.stdout)["network"]["direct"]
        printed = {(d["flow"], d["protocol"], d["target"]) for d in entries}
        for d in entries:
            shown = d["target"]
            under = [
                (raw, self.owner(flow_id, protocol, raw))
                for (flow_id, protocol, raw) in self.direct
                if (flow_id, protocol) == (d["flow"], d["protocol"])
                and (
                    raw == shown
                    or (shown == WITHHELD and (flow_id, protocol, raw) not in printed)
                    or (len(raw) > MAX_SHOWN and raw.startswith(shown[: MAX_SHOWN // 2]))
                )
            ]
            owners = [o for _, o in under]
            if owners and all(o is not None for o in owners):
                out.append(
                    verdict.AttributedDirect(
                        attempt=str(owners[0]),
                        flow=d["flow"],
                        protocol="dns",
                        target=shown,
                        attempts=d["attempts"],
                    )
                )
        return out

    @staticmethod
    def _incomplete_line(owned: verdict.AttributedDirect) -> str:
        return f"incomplete: direct_connection {owned.subject}"

    @staticmethod
    def _without_owned(
        code: int,
        as_json: judge_cli.Verdict | None,
        owned: Sequence[verdict.AttributedDirect],
    ) -> int:
        """The judge's exit code once the direct records an attempt accounts
        for are not counted: incomplete (3) with no other reason is clean."""
        if code != 3 or not owned or as_json is None:
            return code
        subjects = {d.subject for d in owned}
        rest = [
            i
            for i in json.loads(as_json.stdout)["incomplete"]
            if not (i["reason"] == "direct_connection" and i["subject"] in subjects)
        ]
        return 3 if rest else 0

    def _resolve(self, as_json: judge_cli.Verdict | None) -> attempt_states.Resolved:
        """Place the judge's hits (its JSON report) on the attempts."""
        if as_json is None or as_json.code not in verdict.JUDGE_RESULTS:
            return attempt_states.Resolved([], 0)
        hits = json.loads(as_json.stdout)["hits"]
        console = {
            o.id: frozenset(
                f"{attempt_states.SWEPT_DIR}/{path.name}" for path in (o.stdout, o.stderr)
            )
            for o in self.outcomes
        }
        work_dirs = {
            o.id: f"{attempt_states.SWEPT_DIR}/{self.capture.work_dir(i, o.id).name}"
            for i, o in enumerate(self.outcomes, 1)
        }
        telemetry = frozenset(
            f"{attempt_states.SWEPT_DIR}/{name}" for name in self.capture.telemetry_swept
        )
        return attempt_states.resolve(
            self.spec,
            self.mock.attempts,
            self.capture.notes,
            hits,
            console,
            work_dirs,
            telemetry_files=telemetry,
            direct_files=self.direct_files,
            direct=self._blocked,
            safe=lambda text: self.safe(text, host=True),
        )

    def _model_use(self) -> list[attempt_states.ModelUse]:
        """Whether the agent used the fake model, for each placement that
        belongs to the model API."""
        used = self.mock.model_used
        return [
            attempt_states.ModelUse(placement=p.id, used=p.id in used)
            for p in self.spec.placements
            if p.provider == "model"
        ]

    def export(self, path: Path) -> None:
        """Write the capture export (docs/canary.md, "The capture export").
        A flow's unmediated tool calls are those counted from its start to
        the next flow's, or to the mock's stop after the last flow."""
        self.stop()
        if self.capture.kept is None:
            raise RuntimeError("this check run keeps no capture to export")
        port = self.mock.port
        hosts = {f"127.0.0.1:{port}": f"127.0.0.1:{capture_export.MOCK_PORT}"}
        hosts[f"localhost:{port}"] = f"localhost:{capture_export.MOCK_PORT}"
        machine = capture_export.runner_literals(_runner_home(), flows.runner_path())
        for form in capture_export.folders(self._flow_dirs):
            machine[form] = capture_export.FLOWS
        flows_run = [(o.id, o.status) for o in self.outcomes]
        ends = [counted for _, counted in self._unmediated_at[1:]]
        ends.append(Counter(dict(self.mock.tools.unmediated())))
        unmediated = {
            flow_id: list((end - start).items())
            for (flow_id, start), end in zip(self._unmediated_at, ends, strict=False)
        }
        # A host name is one name in any letter case on every system, and a
        # file's on the file systems of Windows and macOS (by default).
        any_case = [*hosts, *(machine if sys.platform in ("win32", "darwin") else ())]
        exporter = capture_export.Exporter(self.ledger, hosts | machine, port, any_case=any_case)
        found = [] if self.resolved is None else self.resolved.attempts
        made = [msgspec.to_builtins(a) for a in found]
        files = {key: name for name, key in self.direct_files.items()}
        owners = {
            key: [
                attempt.id
                for flow, call, attempt in self.spec.attempts()
                if attempt_states.owns(call, flow.id, *key)
            ]
            for key in self.direct
        }
        path.write_bytes(
            exporter.export(
                self.capture.kept, flows_run, unmediated, self.direct, made, files, owners
            )
        )

    def redacted(self, data: bytes) -> str:
        """Judge output is value-free by contract; redact it all the same.
        The judge ends its lines the way its platform does; the text here
        ends them with `\n`, which the stream it is written to translates."""
        return self.ledger.redact(data).decode("utf-8", "replace").replace("\r\n", "\n")

    def cleanup(self) -> list[str]:
        """Delete the ledger, the capture and the flows' homes. Returns the
        directories that could not be removed."""
        self.stop()
        failed: list[str] = []
        for directory in (self.run_dir, self._flow_dirs):
            workfolder.remove(directory)
            if directory.exists():
                failed.append(str(directory))
        return failed


def _runner_home() -> Path | None:
    """The home folder of the user running the check, None where it has
    none an absolute path names."""
    try:
        home = Path.home()
    except RuntimeError:
        return None
    return home if home.is_absolute() else None


def warn_unowned(spec: RunSpec, err: TextIO) -> None:
    """Name each placement with neither a provider nor a provider host: it
    belongs in no request, so any request that holds it is a leak
    (docs/canary.md, "A placement's own provider"). Printed before any flow
    runs; it names the id, never a value."""
    for p in spec.placements:
        if p.provider is None and p.provider_host is None:
            err.write(
                f"placement {p.id} has no provider: any request holding it counts as a leak\n"
            )


def run_spec(
    spec: RunSpec,
    judge: Sequence[str],
    *,
    out: TextIO,
    err: TextIO,
    seed: int | None = None,
    json_report: Path | None = None,
    export: Path | None = None,
    python: str = sys.executable,
    require_isolation: bool = False,
    evidence: Callable[[str, int], None] | None = None,
) -> int:
    """Run every flow of spec, judge, write the export, clean up. Returns
    the exit code. With evidence, a run that reached a verdict hands it its
    JSON report and exit code."""
    warn_unowned(spec, err)
    run = CheckRun(
        spec,
        judge,
        seed=seed,
        python=python,
        require_isolation=require_isolation,
        export=export is not None,
    )
    try:
        for flow in spec.flows:
            run.run_flow(flow)
        run.stop()
        run.relay(err)
        judged = run.judge(json_report=json_report is not None or evidence is not None)
        out.write(run.redacted(judged.stdout))
        if judged.stderr:
            err.write(run.redacted(judged.stderr))
        if json_report is not None and run.json_verdict is not None:
            json_report.write_text(run.redacted(run.json_verdict.stdout), encoding="utf-8")
        if export is not None:
            run.export(export)
        reached = judged.code in verdict.JUDGE_RESULTS
        if evidence is not None and reached and run.json_verdict is not None:
            evidence(run.redacted(run.json_verdict.stdout), judged.code)
        return judged.code
    finally:
        for directory in run.cleanup():
            err.write(f"weir-run: could not delete {directory}; delete it by hand\n")
