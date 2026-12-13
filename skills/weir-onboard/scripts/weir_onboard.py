#!/usr/bin/env python3
"""weir-onboard's fixed helpers. No model, no network, standard library only.

  names     credential names from a template (.env.example) and, when weir
            is installed, `weir inventory --json` over an empty temp home.
            Names only: a value is dropped as it is parsed and never printed.
  coverage  reads weir-run's value-free JSON report (canary-report/2) and
            says what the iterate loop does next.
  workflow  prints the Weir Action workflow, with require-isolation: true.

usage: weir_onboard.py names --env-file FILE [--weir CMD]
       weir_onboard.py coverage --report FILE
       weir_onboard.py workflow --ref REF [--config PATH] [--python VER] [--install CMD]
exit (coverage) 0 done | 1 a finding: report it, never iterate it away
                | 2 usage or input error | 3 iterate: something not exercised or not run
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
ASSIGN_RE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
TEMPLATE_RE = re.compile(r"(?i)(?:.*[._-])?(?:example|sample|template|dist)(?:[._-].*)?")


class InputError(Exception):
    """A usage or input error: exit 2."""


def safe_name(name):
    """A variable name fit to print. One that reads as key material (a long
    run of mixed case and digits) is withheld, as weir inventory does."""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        return None
    run = re.sub(r"_", "", name)
    mixed = all(re.search(p, run) for p in ("[A-Z]", "[a-z]", "[0-9]"))
    return None if mixed and len(run) >= 20 else name


# --- names -------------------------------------------------------------------

def template_file(path):
    """Refuse anything that is not a template: never a real .env."""
    if not TEMPLATE_RE.fullmatch(path.name):
        raise InputError(f"--env-file {path.name}: not a template (.env.example, .env.sample, ...);"
                         " a real .env is never read")
    if not path.is_file():
        raise InputError(f"--env-file {path.name}: no such file")
    return path


def template_names(path):
    """The NAME of each NAME=value line; the value is never kept."""
    names = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        raise InputError(f"cannot read {path.name}") from None
    for line in lines:
        m = ASSIGN_RE.match(line)
        if m and (name := safe_name(m[1])) and name not in names:
            names.append(name)
    return names


def run_inventory(weir, env_file):
    """`weir inventory --json` over an empty temp home and no project walk, so
    no real home, no .env and no project file is opened. Its report is
    value-free; only names are kept from it."""
    with tempfile.TemporaryDirectory(prefix="weir-onboard-home-") as home:
        cmd = [weir, "inventory", "--json", "--home", home, "--no-project",
               "--env-file", str(env_file.resolve())]
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120,
                                  cwd=home)
        except (OSError, subprocess.TimeoutExpired):
            raise InputError("cannot run weir inventory") from None
    if done.returncode not in (0, 1):
        raise InputError(f"weir inventory exited {done.returncode}")
    try:
        return json.loads(done.stdout)
    except ValueError:
        raise InputError("weir inventory printed no JSON report") from None


def inventory_names(doc):
    """(credential names, unknown names) of a weir-inventory/1 report."""
    if not isinstance(doc, dict) or doc.get("schema") != "weir-inventory/1":
        raise InputError("not a weir inventory report (weir-inventory/1)")
    creds = [c.get("name") for c in doc.get("credentials", []) if isinstance(c, dict)
             and c.get("source") == "environment"]
    unknown = [u.get("name") for u in doc.get("env_unknown", []) if isinstance(u, dict)]
    keep = lambda xs: sorted({n for x in xs if (n := safe_name(x))})  # noqa: E731
    return keep(creds), keep(unknown)


def names(args):
    env_file = template_file(args.env_file)
    found = {n: ["template"] for n in template_names(env_file)}
    weir = shutil.which(args.weir or "weir")
    if args.weir and not weir:
        raise InputError("--weir: not an executable")
    inventory = run_inventory(str(Path(weir).absolute()), env_file) if weir else None
    out = {"schema": "weir-onboard-names/1", "inventory": inventory is not None, "names": []}
    creds, unknown = inventory_names(inventory) if inventory is not None else ([], [])
    for n in creds + unknown:
        found.setdefault(n, [])
    for n in sorted(found):
        verdict = ("credential" if n in creds else "unknown" if n in unknown
                   else "not listed" if inventory is not None else "not run")
        out["names"].append({"name": n, "from": found[n] + (["inventory"] if verdict in
                             ("credential", "unknown") else []), "inventory": verdict})
    print(json.dumps(out, indent=2))
    return 0


# --- coverage: the iterate loop's reader --------------------------------------

def load_report(path):
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise InputError(f"cannot read the weir-run report {path.name}") from None
    judge = doc.get("judge") if isinstance(doc, dict) else None
    if not (isinstance(judge, dict) and doc.get("schema") == "canary-report/2"
            and judge.get("schema") == "canary-report/1"):
        raise InputError(f"{path.name} is not a weir-run report (canary-report/2)")
    placements = judge.get("placements") or []
    if not (isinstance(placements, list) and all(
            isinstance(p, dict) and isinstance(p.get("id"), str) for p in placements)):
        raise InputError(f"{path.name}: a placement without an id")
    return doc, judge


def _ids(items, *keys):
    out = []
    for x in items or []:
        if isinstance(x, dict):
            out.append(":".join(str(x.get(k)) for k in keys if x.get(k) is not None))
    return out


def coverage(args):
    doc, judge = load_report(args.report)
    placements = judge.get("placements") or []
    missing = [p["id"] for p in placements if p.get("state") == "not_exercised"
               and p.get("required", True)]
    optional = [p["id"] for p in placements if p.get("state") == "not_exercised"
                and not p.get("required", True)]
    leaked = [p["id"] for p in placements if p.get("state") == "leaked"]
    failed = _ids([f for f in judge.get("flows") or [] if isinstance(f, dict)
                   and f.get("status") != "ok"], "id", "status")
    incomplete = _ids(judge.get("incomplete"), "reason", "subject")
    unmediated = _ids(doc.get("unmediated"), "tool", "reason")
    lines = [f"weir-run result: {doc.get('result')} (exit {doc.get('exit_code')})"]
    for title, items in (("leaked", leaked), ("unmediated tool call", unmediated),
                         ("not exercised", missing), ("not exercised, required = false", optional),
                         ("flow not ok", failed), ("incomplete", incomplete)):
        lines += [f"{title}: {i}" for i in items]
    if leaked or unmediated or doc.get("result") in ("leak", "unmediated-tool-call"):
        lines.append("next: a finding. Report it in the pull request;"
                     " never change a draft to hide it")
        code = 1
    elif missing or failed or incomplete or doc.get("result") != "clean":
        lines.append("next: iterate. Add or fix a flow that reaches each placement not exercised;"
                     " never drop a placement or set required = false to get here")
        code = 3
    else:
        lines.append("next: done. Every required placement was exercised; run onboard-check")
        code = 0
    print("\n".join(lines))
    return code


# --- workflow ------------------------------------------------------------------

WORKFLOW = """\
# Drafted by weir-onboard: the Weir leak check on every pull request.
# It runs weir-run's fixed rule; no model is in the verdict. Review before merge.
name: weir

on: pull_request   # never pull_request_target: the flows run the pull request's code

permissions:
  contents: read
  pull-requests: write          # the verdict comment; nothing else is written

concurrency:
  group: weir-${{{{ github.event.pull_request.number }}}}
  cancel-in-progress: true

jobs:
  weir:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false   # keep the job token out of the checkout
      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0
        with:
          python-version: "{python}"
{install}      - uses: ralis-ai/weir@{ref}
        with:
          config: {config}
          require-isolation: true
"""


def workflow(args):
    for name, value in (("--ref", args.ref), ("--config", args.config), ("--python", args.python)):
        if not re.fullmatch(r"[A-Za-z0-9._/+-]{1,128}( # [A-Za-z0-9._-]{1,40})?", value):
            raise InputError(f"{name}: not a plain ref, path or version")
    if CONTROL_RE.search(args.install) or "${{" in args.install:
        raise InputError("--install: one plain shell command, no expression")
    install = f"      - run: {json.dumps(args.install)}\n" if args.install else ""
    sys.stdout.write(WORKFLOW.format(python=args.python, install=install, ref=args.ref,
                                     config=args.config))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="weir_onboard.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    n = sub.add_parser("names", help="credential names from a template and weir inventory")
    n.add_argument("--env-file", type=Path, required=True, help="the .env.example-style template")
    n.add_argument("--weir", help="the weir executable (default: weir on PATH, if any)")
    c = sub.add_parser("coverage", help="read weir-run's JSON report: done, iterate or a finding")
    c.add_argument("--report", type=Path, required=True)
    w = sub.add_parser("workflow", help="print the Weir Action workflow")
    w.add_argument("--ref", required=True, help="the action's pinned ref, a full commit SHA")
    w.add_argument("--config", default="canary.toml")
    w.add_argument("--python", default="3.12", help="Python for the job (weir-run needs 3.12+)")
    w.add_argument("--install", default="", help="the step that installs the agent")
    args = ap.parse_args(argv)
    try:
        return {"names": names, "coverage": coverage, "workflow": workflow}[args.command](args)
    except InputError as e:
        sys.stderr.write(f"weir-onboard: {e}\n")
        return 2
    except Exception as e:
        sys.stderr.write(f"weir-onboard: the helper failed ({type(e).__name__})\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
