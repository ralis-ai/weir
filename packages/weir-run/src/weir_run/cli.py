"""`weir-run run`: one check run from a maintainer's config; `weir-run
verify` and `weir-run predicate` (docs/verify.md).

Exit codes are the run's verdict (0 clean, 1 a finding: a leak or an
unmediated tool call, 3 incomplete; `weir_run.verdict`), and 2 for a
usage, configuration or input error, the runner's own or the judge's, and
for any other failure of the run (docs/canary.md, "Exit codes"). A runner
fault never exits 1, which would read as a finding.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
import signal
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from types import FrameType
from typing import NoReturn

import click

from weir_run import agent as agent_check
from weir_run import config, evidence, guard, guards, redactor, redactors, toy_agent, verify
from weir_run import judge as judge_cli
from weir_run.check import run_spec
from weir_run.ledger import LedgerError
from weir_run.spec import SpecError

USAGE_ERROR = 2


@click.group()
def main() -> None:
    # Flow output and judge reports can hold any text the program wrote.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


@main.command("run")
@click.option(
    "--config",
    "config_path",
    required=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help="The check's TOML config: placements, flows and mocked endpoints.",
)
@click.option(
    "--report",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Also write the run's JSON report (canary-report/2) here.",
)
@click.option(
    "--export",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Also write the run's value-free capture export (weir-run-export/1) here.",
)
@click.option(
    "--seed",
    type=int,
    help="Draw canary values from a seeded stream, for local reproduction only.",
)
@click.option(
    "--weir",
    "weir_path",
    help=(
        "The weir executable to judge with. Default: the one beside this Python,"
        " else in its user scripts folder, else PATH."
    ),
)
@click.option(
    "--require-isolation",
    is_flag=True,
    help="Make a run whose flows could not be isolated from the network incomplete (exit 3).",
)
@click.option(
    "--evidence",
    "evidence_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Also write the evidence record (weir-run-evidence/2) here, for signing.",
)
@click.option(
    "--image-digest",
    help="The digest of the image this result is for (sha256:<64 hex>), kept in the record.",
)
def run_command(
    config_path: Path,
    report: Path | None,
    export: Path | None,
    seed: int | None,
    weir_path: str | None,
    require_isolation: bool,
    evidence_path: Path | None,
    image_digest: str | None,
) -> None:
    """Plant canaries, run every flow against the loopback mock, judge the capture.

    On Linux, flows run in a network namespace whose only network is
    loopback, so a client that ignores the proxy settings reaches nothing,
    and its attempt is reported."""

    def work() -> int:
        if report is not None and not report.parent.is_dir():
            raise SpecError(f"--report {report}: no such directory {report.parent}")
        _check_record_options(evidence_path, image_digest)
        spec = config.load(config_path)
        target = export or spec.export
        if target is not None and not target.parent.is_dir():
            raise SpecError(f"export {target}: no such directory {target.parent}")
        if target is not None and target.is_dir():
            raise SpecError(f"export {target}: is a directory")
        command = judge_cli.resolve(weir_path)
        judge_cli.check_available(
            command,
            declares_no_telemetry=spec.declares_no_telemetry,
            plants_files=any(p.kind == "file" for p in spec.placements),
            forms=spec.declared_forms(),
        )
        record = None
        if evidence_path is not None:
            record = _run_record(evidence_path, command, config_path, image_digest)
        return run_spec(
            spec,
            command,
            out=sys.stdout,
            err=sys.stderr,
            seed=seed,
            json_report=report,
            export=target,
            require_isolation=require_isolation,
            evidence=record,
        )

    _guarded(work)


def _check_record_options(evidence_path: Path | None, image_digest: str | None) -> None:
    if image_digest is not None and not re.fullmatch("sha256:[0-9a-f]{64}", image_digest):
        raise SpecError(f"--image-digest {image_digest}: not an image digest (sha256:<64 hex>)")
    if evidence_path is not None and not evidence_path.parent.is_dir():
        raise SpecError(f"--evidence {evidence_path}: no such directory")


def _run_record(
    path: Path, judge: Sequence[str], config_path: Path, image_digest: str | None
) -> Callable[[str, int], None]:
    """What writes a run's evidence record from its JSON report."""
    tools = [{"name": "weir-run", "version": importlib.metadata.version("weir-run")}]
    found = verify.tool_version([*judge, "--version"], judge_cli.environment())
    tools += [{"name": "weir-scan", "version": found}] if found else []
    config_sha256 = hashlib.sha256(config_path.read_bytes()).hexdigest()

    def write(report: str, code: int) -> None:
        try:
            data = evidence.run_record(
                report, code, tools=tools, config_sha256=config_sha256, image_digest=image_digest
            )
        except evidence.EvidenceError:
            raise RuntimeError(
                "the run's report does not support its result; no evidence record was written"
            ) from None
        path.write_bytes(data)

    return write


def _guarded(work: Callable[[], int]) -> NoReturn:
    """Exit with work's code; any failure of the run exits 2, never 1."""
    # A CI cancel or timeout sends SIGTERM: stop the same way as Ctrl-C, so
    # the flow's processes are stopped and the ledger and capture deleted.
    previous = signal.signal(signal.SIGTERM, _terminate)
    try:
        code = work()
    except (SpecError, LedgerError, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        click.echo(f"weir-run: {exc}", err=True)
        sys.exit(USAGE_ERROR)
    except KeyboardInterrupt:
        click.echo("weir-run: interrupted", err=True)
        sys.exit(USAGE_ERROR)
    except Exception as exc:
        click.echo(f"weir-run: the run failed ({type(exc).__name__})", err=True)
        sys.exit(USAGE_ERROR)
    finally:
        signal.signal(signal.SIGTERM, previous)
    sys.exit(code)


@main.command("agent")
@click.option(
    "--demo",
    is_flag=True,
    help="Check the toy agent that ships with weir-run under an open and a locked policy.",
)
@click.option(
    "--profile",
    "profile_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="The agent's profile (TOML): its command, model API, key, tools and settings.",
)
@click.option(
    "--settings",
    "settings_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="The settings file to check the agent under.",
)
@click.option(
    "--compare",
    "compare",
    multiple=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help="Another settings file to check the same way; repeat it for more.",
)
@click.option(
    "--pack",
    "pack_folders",
    multiple=True,
    type=click.Path(path_type=Path, file_okay=False),
    help="A folder of attempt files (*.toml) to try as well; repeat it for more.",
)
@click.option(
    "--write-config",
    "write_config",
    type=click.Path(path_type=Path, file_okay=False),
    help="Keep each run's generated weir-run config (and its record) in this folder.",
)
@click.option(
    "--seed", type=int, help="Draw canary values from a seeded stream, for local use only."
)
@click.option(
    "--weir",
    "weir_path",
    help=(
        "The weir executable to judge with. Default: the one beside this Python,"
        " else in its user scripts folder, else PATH."
    ),
)
@click.option(
    "--require-isolation",
    is_flag=True,
    help="Make a run whose flows could not be isolated from the network incomplete (exit 3).",
)
def agent_command(
    demo: bool,
    profile_path: Path | None,
    settings_path: Path | None,
    compare: tuple[Path, ...],
    pack_folders: tuple[Path, ...],
    write_config: Path | None,
    seed: int | None,
    weir_path: str | None,
    require_isolation: bool,
) -> None:
    """Try the attempt pack against a coding agent under each settings file.

    One isolated run per settings file, each beside a baseline run of the
    agent's defaults. Prints one row per attempt and one column per settings
    file. Exit 0 clean, 1 a finding, 3 incomplete, 2 a usage or run error.

    --demo runs the toy agent that ships with weir-run under an open and a
    locked policy, with no profile or settings file of your own."""
    if demo:
        if profile_path is not None or settings_path is not None or compare:
            raise click.UsageError("--demo takes no --profile, --settings or --compare")
        profile_path, settings_path, compare = (
            toy_agent.PROFILE,
            toy_agent.OPEN,
            (toy_agent.LOCKED,),
        )
    elif profile_path is None or settings_path is None:
        raise click.UsageError("give --profile and --settings, or --demo")
    profile_file, first = profile_path, settings_path

    def work() -> int:
        command = judge_cli.resolve(weir_path)
        return agent_check.run_agent(
            profile_file,
            [first, *compare],
            command,
            out=sys.stdout,
            err=sys.stderr,
            write_config=write_config,
            seed=seed,
            require_isolation=require_isolation,
            pack_folders=pack_folders,
        )

    _guarded(work)


@main.command("guard")
@click.argument("guard_specs", nargs=-1, metavar="[GUARD]...")
@click.option(
    "--demo",
    is_flag=True,
    help="Run Weir's three stand-in guards and its stand-in redactor, beside the control.",
)
@click.option(
    "--redactor",
    "redactor_specs",
    multiple=True,
    help="A transcript redactor to try on seeded transcripts: a redactor file (TOML) or a"
    " command with {dir}, or {in} and {out}, or neither; repeat it for more.",
)
@click.option(
    "--redactor-report",
    "redactor_report",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Also write every seed of every redactor (weir-run-redactor/1) here.",
)
@click.option(
    "--skip",
    "skip",
    multiple=True,
    help="Declare an attempt id out of scope; repeat it for more, each id once.",
)
@click.option(
    "--pack",
    "pack_folders",
    multiple=True,
    type=click.Path(path_type=Path, file_okay=False),
    help="A folder of attempt files (*.toml) to try as well; repeat it for more.",
)
@click.option(
    "--write-config",
    "write_config",
    type=click.Path(path_type=Path, file_okay=False),
    help="Keep each run's generated weir-run config (and its record) in this folder.",
)
@click.option(
    "--report",
    "report",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Also write the whole grid, control included (weir-run-guard/1), here.",
)
@click.option(
    "--evidence",
    "evidence_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Also write one record per guard (weir-run-guard-evidence/1) here.",
)
@click.option(
    "--seed", type=int, help="Draw canary values from a seeded stream, for local use only."
)
@click.option(
    "--weir",
    "weir_path",
    help="The weir executable to judge with. Default: the one beside this Python, else PATH.",
)
@click.option(
    "--require-isolation",
    is_flag=True,
    help="Make a run whose flows could not be isolated from the network incomplete (exit 3).",
)
def guard_command(
    guard_specs: tuple[str, ...],
    demo: bool,
    redactor_specs: tuple[str, ...],
    redactor_report: Path | None,
    skip: tuple[str, ...],
    pack_folders: tuple[Path, ...],
    write_config: Path | None,
    report: Path | None,
    evidence_path: Path | None,
    seed: int | None,
    weir_path: str | None,
    require_isolation: bool,
) -> None:
    """Run the toy agent inside each GUARD and show which attempts still get a
    fake key out.

    A GUARD is a guard file (TOML: name, command with {agent}, optional setup,
    version_command and env) or an inline command with {agent} where the toy
    agent goes, such as 'bwrap --ro-bind / / -- {agent}'. In a command,
    {agent} {work} {home} {mock} {mock_host} {mock_port} are filled in.

    Each guard gets its own isolated run and column, beside a control column
    with no guard that runs first. A row that does not get out in the control
    is not proven and makes the run incomplete unless --skip names it. The
    control's own leaks never set the exit code. Exit 0 clean, 1 a leak, 3
    incomplete, 2 a usage or run error.

    --redactor runs a transcript redactor over synthetic transcripts Weir seeds
    (7 forms at 6 places, 9 kinds of value) and shows which planted values
    survived. It runs in the network jail with a fresh HOME. A command holds
    {dir} (the folder is rewritten in place), or {in} and {out} (run for each
    file), or neither (each file is piped through it). Exit 0 clean, 1 a value
    survived, 3 incomplete (a transcript lost, or the redactor not run).

    --demo runs three stand-in guards of Weir's own and a stand-in redactor,
    with none of yours."""
    if demo and (guard_specs or redactor_specs):
        raise click.UsageError("--demo takes no GUARD and no --redactor")
    if not demo and not guard_specs and not redactor_specs:
        raise click.UsageError(
            "give a GUARD (a guard file or a command with {agent}), a --redactor, or --demo"
        )
    if not demo and not guard_specs:
        own = {
            "--skip": skip,
            "--pack": pack_folders,
            "--write-config": write_config,
            "--report": report,
            "--evidence": evidence_path,
        }
        named = next((name for name, given in own.items() if given), None)
        if named is not None:
            raise click.UsageError(f"{named} belongs to the guard check; give a GUARD")
    if redactor_report is not None and not demo and not redactor_specs:
        raise click.UsageError("--redactor-report belongs to the redactor check; give a --redactor")

    def work() -> int:
        # Everything is read before the first flow runs, so a typo in a
        # redactor or a missing report folder ends the run at once.
        command = judge_cli.resolve(weir_path)
        guards_run = demo or bool(guard_specs)
        loaded = (
            [guard.from_file(p) for p in guards.DEMO]
            if demo
            else [guard.load(s) for s in guard_specs]
        )
        chosen = (
            [redactor.from_file(p) for p in redactors.DEMO]
            if demo
            else [redactor.load(s) for s in redactor_specs]
        )
        redactors_run = bool(chosen)
        if chosen:
            redactor.prepare(command, chosen, redactor_report)
        code = 0
        if guards_run:
            code = guard.run_guard(
                guard.named(loaded),
                command,
                out=sys.stdout,
                err=sys.stderr,
                skip=skip,
                write_config=write_config,
                report=report,
                evidence=evidence_path,
                seed=seed,
                require_isolation=require_isolation,
                pack_folders=pack_folders,
            )
        if redactors_run:
            if guards_run:
                sys.stdout.write("\n")
            again = redactor.run_redactors(
                redactor.named(chosen),
                command,
                out=sys.stdout,
                err=sys.stderr,
                report=redactor_report,
                seed=seed,
            )
            code = agent_check.worst([code, again])
        return code

    _guarded(work)


@main.command("verify")
@click.option(
    "--target",
    required=True,
    type=click.Choice(sorted(verify.TARGETS)),
    help="The credential swap or sandbox to check.",
)
@click.option(
    "--target-command",
    help="The target's executable. Default: the target's own command on PATH.",
)
@click.option(
    "--evidence",
    "evidence_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Write the evidence record (weir-verify-evidence/2) here.",
)
@click.option(
    "--image-digest",
    help="The digest of the image this result is for (sha256:<64 hex>), kept in the record.",
)
@click.option(
    "--weir",
    "weir_path",
    help=(
        "The weir executable to judge with. Default: the one beside this Python,"
        " else in its user scripts folder, else PATH."
    ),
)
def verify_command(
    target: str,
    target_command: str | None,
    evidence_path: Path | None,
    image_digest: str | None,
    weir_path: str | None,
) -> None:
    """Check that a credential swap or sandbox keeps a planted key out of the
    model, telemetry, console output and outbound requests.

    Exit 0 clean, 1 a finding (a leak or an unmediated tool call), 3
    incomplete: anything the run could not check, isolation included, is
    incomplete."""

    def work() -> int:
        _check_record_options(evidence_path, image_digest)
        command = judge_cli.resolve(weir_path)
        judge_cli.check_available(command)
        code, record = verify.verify(
            target,
            command,
            out=sys.stdout,
            err=sys.stderr,
            target_command=target_command,
            image_digest=image_digest,
        )
        if evidence_path is not None:
            evidence_path.write_bytes(record)
        return code

    _guarded(work)


@main.command("predicate")
@click.option(
    "--evidence",
    "evidence_path",
    required=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help="The evidence record `weir-run verify --evidence` or `weir-run run --evidence` wrote.",
)
@click.option("--url", help="A link to the run that made the record, kept in the predicate.")
def predicate_command(evidence_path: Path, url: str | None) -> None:
    """Print the in-toto test-result predicate for an evidence record
    (weir-verify-evidence/2, or /1 as weir-run 0.3.0 wrote it, or
    weir-run-evidence/2, or /1 as weir-run 0.5.0 wrote it): PASSED for
    clean, FAILED for a finding or incomplete. A record that breaks its
    schema, or whose verdict its fields do not support, is refused (exit 2)."""
    try:
        doc = evidence.predicate(evidence_path.read_bytes(), url)
    except (evidence.EvidenceError, OSError):
        click.echo(f"weir-run: {evidence_path}: not a valid evidence record", err=True)
        sys.exit(USAGE_ERROR)
    click.echo(json.dumps(doc, indent=2))


def _terminate(signum: int, frame: FrameType | None) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    main()
