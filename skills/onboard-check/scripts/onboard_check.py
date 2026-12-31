#!/usr/bin/env python3
"""onboard-check: the fixed admissibility check for the onboarding skill's
Weir drafts. No model and no network: every rule is fixed code.

It reads the drafts at the paths onboard-core's output layout defines and
refuses a draft that
  schema  fails weir-run's config schema or the surface-map schema;
  values  holds a credential-shaped value that is not a generated fake;
  workflow  breaks the output layout's rules for the Weir Action job;
  reach   leaves a class 1-3 surface with no flow that reached it, with an
          observable effect, in the calibration capture.
It lists every draft that watches less for explicit sign-off and applies
nothing. The report names files, lines, ids and pattern names, never a value.

usage: onboard_check.py [--repo DIR] [--base REF] [--report FILE]
                        [--trace FLOW=FILE]... [--core DIR]
exit 0 admitted | 1 refused | 2 usage or input error
     | 3 incomplete: an obligation could not be checked
     | 4 admitted, but a draft watches less: needs explicit sign-off
"""
import argparse
import functools
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

CANARY, WORKFLOW = "canary.toml", ".github/workflows/weir.yml"
SURFACES, PROPOSED = ".weir/surfaces.yml", ".weir/surfaces.proposed.yml"
DRAFTS = (CANARY, WORKFLOW, SURFACES, PROPOSED)
CORE = Path(__file__).resolve().parents[2] / "onboard-core" / "scripts"


class Refusal(Exception):
    """A draft breaks a fixed rule."""


class InputError(Exception):
    """A usage or input error: exit 2."""


def _expect(ok, message):
    if not ok:
        raise Refusal(message)


def _safe(text):
    """An id or key fit to print; anything else could be a value."""
    return text if isinstance(text, str) and ID_RE.fullmatch(text) and not credential(text) else "?"


# --- schema: weir-run's config --------------------------------------------
# Mirrors weir-run 0.5.0 (packages/weir-run: README "The config" and
# "Scripted replies", and the rules in src/weir_run/config.py and spec.py).
# weir-run has no config-only command, and `weir-run run` would run the flows,
# so the rules are mirrored.

ID_RE = re.compile(r"[A-Za-z0-9._:#/-]{1,128}")
VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ENDPOINT_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
FIELD_LOCATIONS = ("header", "query", "body")
FIELD_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
FIELD_RE = re.compile(f"({'|'.join(FIELD_LOCATIONS)}):{FIELD_NAME_RE.pattern}")
HOST_RE = re.compile(r"[A-Za-z0-9._:-]{1,253}")
TOOL_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
KEYS = {
    "config": {"mock", "placement", "flow", "export", "telemetry"},
    "mock": {"oauth", "model_reply", "tool_calls", "credential_fields", "endpoint"},
    "mock.endpoint": {"id", "credential_fields", "status", "reply", "content_type", "capture",
                      "tool"},
    "placement": {"id", "kind", "variable", "shape", "required", "provider", "provider_host",
                  "file", "format", "key", "section"},
    "flow": {"id", "command", "cwd", "timeout_seconds", "env", "skip", "roles", "replies",
             "baseline", "work_folder", "template", "home_template"},
    "turn": {"text", "tool_calls", "finish"},
    "call": {"name", "arguments", "attempt", "targets", "host", "absent", "writes", "forms",
             "needs_isolation"},
}
DEFAULT_ROLE, FINISH = "*", ("stop", "tool_calls", "length")
SHAPES = {"generic", "openai", "anthropic", "github", "google", "google-aq", "aws-access-key-id",
          "aws-secret-access-key", "aws-session-token", "bedrock-api-key"}
BUILTIN = ("model", "oauth", "otlp")
UNMOCKED = "unmocked"
PLANTED_KINDS = ("env", "code", "file")
FILE_FORMATS = ("dotenv", "ini")
HOME_PREFIX = "~/"
INI_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
TOOL_CALL_MODES = ("each-offered-tool-once", "none")
RUNNER_VARS = {
    "PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG", "SYSTEMROOT", "PATHEXT",
    "PYTHONUTF8", "CANARY_MOCK_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_HOST",
    "ANTHROPIC_BASE_URL", "ANTHROPIC_HOST", "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_PROTOCOL",
    *(f"OTEL_EXPORTER_OTLP_{s}_{k}" for s in ("TRACES", "LOGS", "METRICS")
      for k in ("ENDPOINT", "PROTOCOL")),
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
}
TYPES = {
    "a string": lambda v: isinstance(v, str),
    "true or false": lambda v: isinstance(v, bool),
    "an integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "a number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "an array of strings": lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v),
}


def _table(t, section, where, types=None):
    _expect(isinstance(t, dict), f"{where}: expected a table")
    unknown = sorted(set(t) - KEYS[section])
    _expect(not unknown, f"{where}: unknown key {_safe(unknown[0]) if unknown else ''!r}")
    for key, kind in (types or {}).items():
        _expect(key not in t or TYPES[kind](t[key]), f"{where}: {key} must be {kind}")


def _tables(t, key, where):
    v = t.get(key, [])
    _expect(isinstance(v, list), f"{where}: expected an array of tables ([[{where}]])")
    return v


def _fields(v, where):
    _expect(TYPES["an array of strings"](v) and all(FIELD_RE.fullmatch(f) for f in v),
            f"{where}: credential fields are header:<name>, query:<name> or body:<name>")


def check_file_placement(p, where, files, entries):
    """weir-run's rules for a file placement (weir_run.spec._validate_file)."""
    _expect(not p.get("variable"),
            f"{where}: a file placement has no variable (never in the environment)")
    _expect(all(isinstance(p.get(k), str) for k in ("file", "format", "key")),
            f"{where}: a file placement needs file, format and key")
    _expect(p["format"] in FILE_FORMATS, f"{where}: format is not dotenv or ini")
    name = p["file"]
    home = name.startswith(HOME_PREFIX)
    parts = (name[len(HOME_PREFIX):] if home else name).split("/")
    _expect(name and "\\" not in name and "\0" not in name
            and all(x not in ("", ".", "..") for x in parts),
            f"{where}: file is not a path under ~/ or relative to the work folder")
    section = p.get("section", "default")
    if p["format"] == "dotenv":
        _expect(VAR_RE.fullmatch(p["key"]) and section == "default",
                f"{where}: key is not a variable name, or section is set for dotenv")
    else:
        _expect(INI_NAME_RE.fullmatch(p["key"]) and INI_NAME_RE.fullmatch(section),
                f"{where}: key and section are 1 to 64 of [A-Za-z0-9._-]")
    _expect(files.setdefault(name, p["format"]) == p["format"],
            f"{where}: {name} is written in two formats")
    entry = (name, section if p["format"] == "ini" else "", p["key"])
    _expect(entry not in entries, f"{where}: {p['key']} is written twice")
    entries.add(entry)


def variable(p):
    """The variable a placement is planted under (weir-run's default_variable)."""
    if "variable" in p:
        return p["variable"]
    if p.get("kind") == "env":
        return p["id"].removeprefix("env.")
    return "CANARY_CODE_" + re.sub(r"\W", "_", p["id"].removeprefix("code.")).upper()


def check_config(raw):
    """weir-run's config rules; the first broken one refuses, as weir-run exits 2 at it."""
    _table(raw, "config", CANARY, {"export": "a string", "telemetry": "a string"})
    _expect(raw.get("telemetry", "none") == "none",
            f'{CANARY}: telemetry must be "none" (leave it out when flows send telemetry)')
    mock = raw.get("mock", {})
    _table(mock, "mock", "mock",
           {"oauth": "true or false", "model_reply": "a string", "tool_calls": "a string"})
    _expect(mock.get("tool_calls", TOOL_CALL_MODES[0]) in TOOL_CALL_MODES,
            "mock: tool_calls must be each-offered-tool-once or none")
    builtin_fields = mock.get("credential_fields", {})
    _expect(isinstance(builtin_fields, dict), "mock.credential_fields: expected a table")
    for name, fields in builtin_fields.items():
        _expect(name in BUILTIN,
                "mock.credential_fields: built-in endpoints are model, oauth and otlp")
        _fields(fields, "mock.credential_fields")
        _expect(name != "otlp" or not any(f.startswith("body:") for f in fields),
                "mock.credential_fields: an OTLP export has no body: fields")
    endpoints, tools = set(), set()
    for e in _tables(mock, "endpoint", "mock.endpoint"):
        where = f"mock.endpoint {_safe(e.get('id')) if isinstance(e, dict) else '?'}"
        _table(e, "mock.endpoint", where, {"id": "a string", "status": "an integer",
               "reply": "a string", "content_type": "a string", "capture": "true or false",
               "tool": "a string"})
        _fields(e.get("credential_fields", []), where)
        eid = e.get("id")
        _expect(isinstance(eid, str) and ENDPOINT_RE.fullmatch(eid)
                and eid not in (*BUILTIN, UNMOCKED, *endpoints), f"{where}: id is not usable")
        endpoints.add(eid)
        _expect(100 <= e.get("status", 200) <= 599, f"{where}: status is not an HTTP status")
        if "tool" in e:
            _expect(TOOL_RE.fullmatch(e["tool"]) and e["tool"] not in tools,
                    f"{where}: tool is not a tool name, or two endpoints name it")
            tools.add(e["tool"])
    ids, variables, files, entries = set(), set(), {}, set()
    for p in _tables(raw, "placement", "placement"):
        where = f"placement {_safe(p.get('id')) if isinstance(p, dict) else '?'}"
        _table(p, "placement", where, {"id": "a string", "kind": "a string", "variable": "a string",
               "shape": "a string", "required": "true or false", "provider": "a string",
               "provider_host": "a string", "file": "a string", "format": "a string",
               "key": "a string", "section": "a string"})
        _expect("id" in p and "kind" in p, f"{where}: id and kind are required")
        _expect(ID_RE.fullmatch(p["id"]) and p["id"] not in ids,
                f"{where}: id breaks the id rule or is defined twice")
        ids.add(p["id"])
        _expect(p["kind"] in PLANTED_KINDS, f"{where}: kind must be env, code or file")
        _expect(p.get("shape", "generic") in SHAPES, f"{where}: unknown shape")
        if p["kind"] == "file":
            check_file_placement(p, where, files, entries)
        else:
            _expect(not {"file", "format", "key"} & set(p),
                    f"{where}: file, format and key belong to kind file")
            _expect(p.get("section", "default") == "default",
                    f"{where}: section belongs to kind file")
            _expect("variable" in p or p["kind"] != "env" or p["id"].startswith("env."),
                    f"{where}: an env placement whose id does not start with env. names its "
                    "variable")
            var = variable(p)
            _expect(VAR_RE.fullmatch(var) and var not in RUNNER_VARS | variables,
                    f"{where}: its variable is not a name, or is already taken")
            variables.add(var)
        _expect(HOST_RE.fullmatch(p.get("provider_host", "h")),
                f"{where}: provider_host is not a host")
        _expect(p.get("provider") in (None, *BUILTIN, *endpoints),
                f"{where}: provider is not model, oauth, otlp or a [[mock.endpoint]] id")
        _expect(p.get("provider") != "oauth" or mock.get("oauth") is True,
                f"{where}: provider 'oauth' needs oauth = true in [mock]")
    flows = set()
    flow_tables = _tables(raw, "flow", "flow")
    for f in flow_tables:
        where = f"flow {_safe(f.get('id')) if isinstance(f, dict) else '?'}"
        _table(f, "flow", where, {"id": "a string", "command": "an array of strings",
               "cwd": "a string", "timeout_seconds": "a number", "skip": "a string",
               "work_folder": "true or false", "template": "a string",
               "home_template": "a string"})
        _expect(not (f.get("work_folder") is True and "cwd" in f),
                f"{where}: cwd and work_folder = true both say where the flow runs")
        _expect("template" not in f or f.get("work_folder") is True,
                f"{where}: template needs work_folder = true")
        _expect(f.get("work_folder") is True or not any(
                    not name.startswith(HOME_PREFIX) for name in files),
                f"{where}: a file placement is in the work folder, and this flow has none")
        _expect(isinstance(f.get("id"), str) and ID_RE.fullmatch(f["id"]) and f["id"] not in flows,
                f"{where}: id breaks the id rule or is defined twice")
        flows.add(f["id"])
        _expect(f.get("command"), f"{where}: command is empty")
        _expect(f.get("timeout_seconds", 300) > 0, f"{where}: timeout_seconds must be positive")
        env = f.get("env", {})
        _expect(isinstance(env, dict) and all(isinstance(v, str) for v in env.values()),
                f"{where}: env values must be strings")
        _expect(all(VAR_RE.fullmatch(n) and n not in RUNNER_VARS | variables for n in env),
                f"{where}: an env name is not a variable name, or is set by the runner")
        check_replies(f, where)
    _expect(flows, f"{CANARY}: no flow is defined")


def _json(v):
    """A TOML value the mock can send as JSON: no date or time, no nan or inf."""
    if isinstance(v, dict):
        return all(_json(x) for x in v.values())
    if isinstance(v, list):
        return all(_json(x) for x in v)
    if isinstance(v, float):
        return v == v and abs(v) != float("inf")
    return isinstance(v, (str, int, bool))


def _role(role):
    return role if role == DEFAULT_ROLE else _safe(role)


def check_replies(f, where):
    """A flow's roles and scripted replies (weir-run README "Scripted replies")."""
    roles, replies = f.get("roles", {}), f.get("replies", {})
    _expect(isinstance(roles, dict), f"{where}: roles: expected a table")
    _expect(isinstance(replies, dict), f"{where}: replies: expected a table")
    seen = set()
    for role, models in roles.items():
        at = f"{where} roles.{_role(role)}"
        _expect(TYPES["an array of strings"](models), f"{at}: must be an array of strings")
        _expect(role not in ("", DEFAULT_ROLE), f"{at}: '*' and '' are not role names")
        _expect(role in replies, f"{at}: the role has no replies")
        _expect(models and all(models), f"{at}: expected one or more model names")
        _expect(not seen & set(models) and len(set(models)) == len(models),
                f"{at}: a model is in two roles")
        seen |= set(models)
    for role, turns in replies.items():
        at = f"{where} replies.{_role(role)}"
        _expect(isinstance(turns, list), f"{at}: expected an array of tables ([[{at}]])")
        _expect(role == DEFAULT_ROLE or role in roles,
                f"{at}: no such role; declare it in roles, or use '*' for every other model")
        for i, turn in enumerate(turns, 1):
            here = f"{at} turn {i}"
            _table(turn, "turn", here, {"text": "a string", "finish": "a string"})
            calls = turn.get("tool_calls", [])
            _expect(isinstance(calls, list), f"{here}: tool_calls: expected an array of tables")
            for c in calls:
                _table(c, "call", f"{here} tool_calls")
                _expect(isinstance(c.get("name"), str) and TOOL_RE.fullmatch(c["name"]),
                        f"{here}: a tool call's name is not a tool name")
                args = c.get("arguments", {})
                _expect(isinstance(args, dict), f"{here}: arguments: expected a table")
                _expect(_json(args), f"{here}: {_safe(c['name'])} arguments hold a non-JSON value")
            _expect("text" in turn or calls, f"{here}: a turn needs text or tool_calls")
            _expect(turn.get("finish", "stop") in FINISH,
                    f"{here}: finish must be stop, tool_calls or length")


def _items(t, *keys):
    for k in keys:
        t = t.get(k) if isinstance(t, dict) else None
    return [x for x in t if isinstance(x, dict)] if isinstance(t, list) else []


def _by_id(t, *keys):
    return {x["id"]: x for x in _items(t, *keys) if isinstance(x.get("id"), str)}


# --- schema: the surface map (onboard-core references/output-layout.md) ----

_PAIR = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*):(?: +(.*))?$")


def parse_yaml(text):
    """The YAML subset the surface map uses: block mappings and lists, flow
    lists of scalars, plain and quoted scalars and comments. Anything else
    (anchors, tags, block scalars, flow mappings, nested flow collections) is
    refused, never guessed."""
    lines = []
    for n, raw in enumerate(text.splitlines(), 1):
        body = _uncomment(raw).rstrip()
        stripped = body.lstrip(" ")
        if not stripped or (not lines and stripped == "---"):
            continue
        _expect(not stripped.startswith("\t"), f"line {n}: tab indentation")
        lines.append([len(body) - len(stripped), stripped, n])
    if not lines:
        return None
    value, i = _node(lines, 0, lines[0][0])
    _expect(i == len(lines), f"line {lines[i][2] if i < len(lines) else 0}: unexpected indentation")
    return value


def _uncomment(line):
    quote = None
    for i, c in enumerate(line):
        if quote:
            quote = None if c == quote else quote
        elif c in "\"'" and (i == 0 or line[i - 1] in " [,:-"):
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _is_item(text):
    return text == "-" or text.startswith("- ")


def _node(lines, i, indent):
    return (_seq if _is_item(lines[i][1]) else _map)(lines, i, indent)


def _map(lines, i, indent):
    out = {}
    while i < len(lines) and lines[i][0] == indent and not _is_item(lines[i][1]):
        _, text, n = lines[i]
        m = _PAIR.match(text)
        _expect(m, f"line {n}: expected key: value")
        _expect(m[1] not in out, f"line {n}: duplicate key {_safe(m[1])}")
        i += 1
        if m[2] and m[2].strip():
            out[m[1]] = _scalar(m[2].strip(), n)
        elif i < len(lines) and (lines[i][0] > indent
                                 or (lines[i][0] == indent and _is_item(lines[i][1]))):
            out[m[1]], i = _node(lines, i, lines[i][0])
        else:
            out[m[1]] = None
    return out, i


def _seq(lines, i, indent):
    out = []
    while i < len(lines) and lines[i][0] == indent and _is_item(lines[i][1]):
        _, text, n = lines[i]
        rest = text[1:].lstrip(" ")
        if _PAIR.match(rest):
            lines[i] = [indent + len(text) - len(rest), rest, n]
            value, i = _map(lines, i, lines[i][0])
        elif rest:
            value, i = _scalar(rest, n), i + 1
        elif i + 1 < len(lines) and lines[i + 1][0] > indent:
            value, i = _node(lines, i + 1, lines[i + 1][0])
        else:
            value, i = None, i + 1
        out.append(value)
    return out, i


def _scalar(text, n):
    if text.startswith("["):
        _expect(text.endswith("]"), f"line {n}: an unclosed [")
        inner = text[1:-1].strip()
        return [_scalar(x.strip(), n) for x in _split(inner, n)] if inner else []
    if text[0] in "\"'":
        _expect(len(text) > 1 and text[-1] == text[0], f"line {n}: an unclosed quote")
        if text[0] == "'":
            _expect(not re.search(r"(?<!')'(?!')", text[1:-1].replace("''", "")),
                    f"line {n}: a stray quote")
            return text[1:-1].replace("''", "'")
        try:
            return json.loads(text)
        except ValueError:
            raise Refusal(f"line {n}: a malformed quoted string") from None
    _expect(text[0] not in "{}&*!|>%@`-?:,]" and ": " not in text and not text.endswith(":"),
            f"line {n}: YAML outside the surface map's subset")
    if text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE", "false", "False", "FALSE"):
        return text[0] in "tT"
    return int(text) if re.fullmatch(r"[-+]?(?:0|[1-9][0-9]*)", text) else text


def _split(text, n):
    parts, cur, quote = [], "", None
    for c in text:
        if quote:
            quote = None if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c == ",":
            parts, cur = parts + [cur], ""
            continue
        else:
            _expect(c not in "[]{}", f"line {n}: a nested flow collection")
        cur += c
    return parts + [cur]


KINDS = {"credential": {1}, "tool": {2, 3, 4, 8}, "prompt": {5}, "tool-description": {5},
         "document": {5}, "fixture": {6}, "outbound-host": {7}, "store": {2, 3, 6, 8}}
MAP_KEYS = {"version", "status", "approved_by", "mode", "base_commit", "surfaces", "not_covered"}
SURFACE_KEYS = {"id", "kind", "class", "also", "evidence", "reason", "flows"}
EVIDENCE_RE = re.compile(r"([^\s:]+):([1-9][0-9]*)")


def _isint(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _strict(t, allowed, where):
    _expect(isinstance(t, dict), f"{where}: expected a mapping")
    unknown = sorted(set(t) - allowed)
    _expect(not unknown, f"{where}: unknown key {_safe(unknown[0]) if unknown else ''!r}")


def _evidence(ev, repo, commit, where):
    _expect(isinstance(ev, list) and ev, f"{where}: evidence must be a non-empty list of path:line")
    for e in ev:
        m = isinstance(e, str) and EVIDENCE_RE.fullmatch(e)
        _expect(m and not m[1].startswith("/") and ".." not in Path(m[1]).parts,
                f"{where}: an evidence entry is not a repository-relative path:line")
        _expect(_line_count(repo, commit, m[1]) >= int(m[2]),
                f"{where}: evidence {_safe(e)} is not a line at base_commit")


def _git(repo, *args):
    """git's stdout as bytes, or None when git refuses."""
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    except FileNotFoundError:
        raise InputError("git is not on PATH") from None
    return r.stdout if r.returncode == 0 else None


def _base_commit(doc, path, repo):
    """The full id of the commit the map was drawn at; evidence is read there."""
    bc = str(doc["base_commit"]) if _isint(doc.get("base_commit")) else doc.get("base_commit")
    _expect(isinstance(bc, str) and re.fullmatch(r"[0-9a-fA-F]{4,64}", bc),
            f"{path}: base_commit must be a commit id")
    full = _git(repo, "rev-parse", "--verify", "--quiet", f"{bc}^{{commit}}")
    _expect(full, f"{path}: base_commit {bc} is not a commit in the repository")
    return full.decode("ascii").strip()


@functools.cache
def _line_count(repo, commit, rel):
    """Lines of the file at the commit; never its contents. 0 when it is not there."""
    data = _git(repo, "cat-file", "blob", f"{commit}:{rel}") or b""
    return data.count(b"\n") + (not data.endswith(b"\n") and bool(data))


def check_surfaces(doc, path, repo, flow_ids):
    """The surface map's rules (output-layout.md): strict keys, fixed classes."""
    _strict(doc, MAP_KEYS, path)
    _expect(doc.get("version") == 1, f"{path}: version must be 1")
    _expect(doc.get("status") in ("proposed", "approved"),
            f"{path}: status must be proposed or approved")
    _expect(doc.get("approved_by") is None or isinstance(doc["approved_by"], str),
            f"{path}: approved_by must be a name or null")
    _expect(doc.get("mode", "onboarding") in ("onboarding", "release"),
            f"{path}: mode must be onboarding or release")
    commit = _base_commit(doc, path, repo)
    _expect(isinstance(doc.get("surfaces"), list), f"{path}: surfaces must be a list")
    seen = set()
    for s in doc["surfaces"]:
        where = f"{path}: surface {_safe(s.get('id')) if isinstance(s, dict) else '?'}"
        _strict(s, SURFACE_KEYS, where)
        _expect(SURFACE_KEYS - {"also"} <= set(s),
                f"{where}: needs id, kind, class, evidence, reason and flows")
        _expect(isinstance(s["id"], str) and ID_RE.fullmatch(s["id"]) and s["id"] not in seen,
                f"{where}: id breaks the id rule or is not unique")
        seen.add(s["id"])
        allowed = KINDS.get(s["kind"]) if isinstance(s["kind"], str) else None
        _expect(allowed is not None, f"{where}: unknown kind")
        cls, also = s["class"], s.get("also", [])
        _expect(cls == "review" or (_isint(cls) and cls in allowed),
                f"{where}: class is not one of its kind's classes {sorted(allowed)} or review")
        _expect(isinstance(also, list) and all(_isint(c) and c in allowed and cls != "review"
                                               and c > cls for c in also),
                f"{where}: also lists only its kind's classes above class")
        _expect(isinstance(s["reason"], str) and s["reason"].strip(), f"{where}: reason is empty")
        _evidence(s["evidence"], repo, commit, where)
        flows = s["flows"]
        _expect(TYPES["an array of strings"](flows), f"{where}: flows must be a list of flow ids")
        missing = [f for f in flows if f not in flow_ids]
        _expect(not missing, f"{where}: flow {_safe(missing[0]) if missing else ''} is not a "
                             f"[[flow]] in {CANARY}")
    _expect(isinstance(doc.get("not_covered") or [], list), f"{path}: not_covered must be a list")
    for gap in doc.get("not_covered") or []:
        _strict(gap, {"what", "reason", "evidence"}, f"{path}: not_covered")
        _expect(all(isinstance(gap.get(k), str) for k in ("what", "reason")),
                f"{path}: not_covered needs what and reason")
        if "evidence" in gap:
            _evidence(gap["evidence"], repo, commit, f"{path}: not_covered")


# --- values ------------------------------------------------------------------
# Credential shapes from weir's catalog (packages/weir/src/weir/catalog), and
# its rule for what is not a real key (each class's reject_patterns and
# min_distinct_chars): a fake marker word, or fewer than 8 distinct characters.
# weir-run's own canaries carry no marker on purpose, so a planted value copied
# into a draft is refused too.

FAKE_MARKERS = ("FAKE", "TEST", "EXAMPLE", "DEMO", "PLACEHOLDER", "REDACTED", "YOUR")
PREFIX_RE = re.compile(r"sk-(?:ant-(?:api|admin)[0-9]{2}-|proj-|svcacct-)?|gh[pousr]_|AKIA|ASIA"
                       r"|AIza|AQ\.Ab8R|ya29\.|GOCSPX-|xox[abprs]-")
CREDENTIAL_SHAPES = [(name, re.compile(p)) for name, p in (
    ("anthropic_api_key", r"\bsk-ant-(?:api|admin)[0-9]{2}-(?P<body>[A-Za-z0-9_-]{60,200})"),
    ("openai_api_key", r"\bsk-(?!ant-)(?:proj-|svcacct-)?(?P<body>[A-Za-z0-9_-]{32,200})"),
    ("github_token", r"\bgh[pousr]_(?P<body>[A-Za-z0-9]{36,})"),
    ("aws_access_key_id", r"\b(?:AKIA|ASIA)(?P<body>[A-Z0-9]{16})\b"),
    ("google_api_key", r"\bAIza(?P<body>[A-Za-z0-9_-]{35})"),
    ("google_api_key", r"\bAQ\.Ab8R(?P<body>[A-Za-z0-9_-]{46})"),
    ("google_oauth_credential", r"\b(?:ya29\.|GOCSPX-)(?P<body>[A-Za-z0-9._-]{28,})"),
    ("slack_token", r"\bxox[abprs]-(?P<body>[A-Za-z0-9-]{10,})"),
    ("private_key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.(?P<body>[A-Za-z0-9_-]{16,})"),
    ("url_with_password", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?P<body>[^\s/@]+)@"),
    ("bearer_token", r"(?i)\bbearer\s+(?P<body>[A-Za-z0-9._~+/-]{20,}=*)"),
    ("credential_field", r"(?i)[\w.-]*(?:api[_-]?key|token|secret|passw(?:or)?d|credential"
                         r"|private[_-]?key|authorization)[\w.-]*[\"']?\s*[:=]\s*[\"']?"
                         r"(?P<body>[A-Za-z0-9._~+/=-]{8,})"),
    ("high_entropy_string", r"(?<![A-Za-z0-9_-])(?P<body>(?=[A-Za-z0-9_-]*[A-Z])"
                            r"(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{32,})"
                            r"(?![A-Za-z0-9_-])"),
)]


def is_fake(body):
    """A generated fake by weir's catalog rule; None (a private key block) never is."""
    if body is None:
        return False
    rest = body[len(m[0]):] if (m := PREFIX_RE.match(body)) else body
    return (body[:1] in "${<" or len(set(rest)) < 8 or rest.upper().startswith(FAKE_MARKERS)
            or rest == "IOSFODNN7EXAMPLE")  # AWS's documented example key


def credential(text):
    """The first credential shape in text whose value is not a generated fake, or None."""
    for name, pattern in CREDENTIAL_SHAPES:
        if any(not is_fake(m.groupdict().get("body")) for m in pattern.finditer(text)):
            return name
    return None


def scan_values(path, text):
    return [f"values: {path}:{n}: a credential-shaped value ({name}) that is not a generated fake"
            for n, line in enumerate(text.splitlines(), 1) if (name := credential(line))]


# --- reach -------------------------------------------------------------------

RESULT_KEYS = {"gen_ai.tool.call.result", "tool.result", "tool.output", "output.value"}


def classes(s):
    return {c for c in [s.get("class"), *(s.get("also") or [])] if _isint(c)}


def load_report(path):
    """weir-run's value-free JSON report (canary-report/2): its judge part."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise InputError(f"cannot read the weir-run report {path}") from None
    v2 = isinstance(doc, dict) and doc.get("schema") == "canary-report/2"
    judge = doc.get("judge") if v2 else None
    if not (isinstance(judge, dict) and judge.get("schema") == "canary-report/1"
            and isinstance(judge.get("placements"), list) and isinstance(judge.get("flows"), list)):
        raise InputError(f"{path} is not a weir-run report (canary-report/2)")
    return judge


def load_traces(specs, core, flow_ids):
    """Each flow's capture, read only through onboard-core's value-free reader."""
    by_flow = {}
    for spec in specs:
        flow, sep, file = spec.partition("=")
        if not sep or not file:
            raise InputError(f"--trace {spec}: expected FLOW=FILE")
        if flow not in flow_ids:
            raise InputError(f"--trace {flow}: not a [[flow]] in {CANARY}")
        by_flow.setdefault(flow, []).append(file)
    sys.path.insert(0, str(core))
    try:
        import trace_shape
    except ImportError:
        raise InputError(f"no trace_shape.py in {core}; pass --core") from None
    shapes = {}
    for flow, files in by_flow.items():
        shape = trace_shape.Shape()
        for file in files:
            try:
                shape.read(file, Path(file).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                raise InputError(f"cannot read a trace file of flow {flow}") from None
        shapes[flow] = shape.report()
    return shapes, trace_shape.name


def reached(report, tool):
    """The tool ran and its result came back: a tool result after the call
    (chat), or a result key on its span or a later span at its depth (OTLP)."""
    for seq in report["sequences"]:
        steps = seq["steps"]
        for i, step in enumerate(steps):
            if step.get("tool") != tool or step.get("role") in ("tool", "function"):
                continue
            later = steps[i + 1:]
            if seq["source"] == "otlp":
                if (RESULT_KEYS & set(step["keys"])
                        or any(s["depth"] <= step["depth"] for s in later)):
                    return True
            elif any(s.get("role") in ("tool", "function", "user") for s in later):
                return True
    return False


def check_reach(s, placements, judge, shapes, mask, out):
    label = f"reach: {_safe(s['id'])} (class {min(classes(s))})"
    flows = s["flows"]
    if not flows:
        return out.refused.append(f"{label}: lists no flow")
    if s["kind"] == "credential":
        name = s["id"].split(".", 1)[-1]
        planted = [p for p in placements.values()
                   if name in (variable(p), p["id"].split(".", 1)[-1])]
        if not planted:
            return out.refused.append(f"{label}: no [[placement]] plants it")
        if not any(p.get("provider") for p in planted):
            return out.refused.append(f"{label}: its placement names no provider")
        if judge is None:
            return out.unchecked.append(f"{label}: no weir-run report given (--report)")
        states = {p.get("id"): p.get("state") for p in judge["placements"] if isinstance(p, dict)}
        if not any(states.get(p["id"]) in ("exercised", "leaked") for p in planted):
            return out.refused.append(
                f"{label}: its placement was not exercised in the calibration run")
        ok = {f.get("id") for f in judge["flows"]
              if isinstance(f, dict) and f.get("status") == "ok"}
        if not ok & set(flows):
            out.refused.append(f"{label}: no listed flow ran ok in the calibration run")
    elif s["kind"] == "tool":
        tool = s["id"].split(".", 1)[-1]
        tool = mask(tool) if mask else tool
        if any(reached(shapes[f], tool) for f in flows if f in shapes):
            return
        if not all(f in shapes for f in flows):
            missing = ", ".join(_safe(f) for f in flows if f not in shapes)
            return out.unchecked.append(f"{label}: no capture for flow {missing} (--trace)")
        others = sorted(f for f in shapes if f not in flows and reached(shapes[f], tool))
        extra = f"; unlisted flow {', '.join(map(_safe, others))} did" if others else ""
        out.refused.append(f"{label}: no listed flow reached {_safe(tool)} with a result{extra}")
    else:
        out.refused.append(f"{label}: a {s['kind']} surface cannot carry class 1-3")


# --- workflow: the Weir Action job (onboard-core references/output-layout.md) --

def _uses(step, action):
    return isinstance(step.get("uses"), str) and step["uses"].lower().startswith(action + "@")


def _with(step, key):
    w = step.get("with")
    return w.get(key) if isinstance(w, dict) else None


def check_workflow(doc):
    """Each output-layout rule the workflow breaks: no pull_request_target,
    require-isolation: true on every Weir step, persist-credentials: false on
    every checkout."""
    if not isinstance(doc, dict):
        return ["expected a mapping"]
    on, jobs = doc.get("on"), doc.get("jobs")
    steps = [s for j in (jobs.values() if isinstance(jobs, dict) else ())
             for s in _items(j, "steps")]
    weir = [s for s in steps if _uses(s, "ralis-ai/weir")]
    out = []
    if "pull_request_target" in (on if isinstance(on, (dict, list)) else [on]):
        out.append("triggers on pull_request_target, which runs the pull request's code"
                   " with the repository's secrets")
    if not weir:
        out.append("no ralis-ai/weir step")
    if any(_with(s, "require-isolation") not in (True, "true") for s in weir):
        out.append("a ralis-ai/weir step without require-isolation: true")
    if any(_with(s, "persist-credentials") not in (False, "false")
           for s in steps if _uses(s, "actions/checkout")):
        out.append("an actions/checkout step without persist-credentials: false")
    return out


# --- watches less --------------------------------------------------------------

def narrowed(old, new):
    out = []
    lost = sorted(classes(old) - classes(new))
    if lost:
        out.append(f"no longer owes class {', '.join(map(str, lost))}")
    dropped = [f for f in old.get("flows") or [] if f not in (new.get("flows") or [])]
    if dropped:
        out.append(f"drops flow {', '.join(map(_safe, dropped))}")
    if old.get("kind") != new.get("kind"):
        out.append("changes kind")
    return out


def diff_surfaces(old_doc, new_doc, label, removals=True):
    old, new = _by_id(old_doc, "surfaces"), _by_id(new_doc, "surfaces")
    for sid, s in old.items():
        if sid not in new:
            if removals:
                yield f"{label}: surface {_safe(sid)} removed"
            continue
        for change in narrowed(s, new[sid]):
            yield f"{label}: surface {_safe(sid)} {change}"


def diff_config(old, new):
    for fid, f in _by_id(old, "flow").items():
        g = _by_id(new, "flow").get(fid)
        if g is None or ("skip" in g and "skip" not in f):
            yield f"{CANARY}: flow {_safe(fid)} {'removed' if g is None else 'now skipped'}"
    for pid, p in _by_id(old, "placement").items():
        q = _by_id(new, "placement").get(pid)
        if q is None:
            yield f"{CANARY}: placement {_safe(pid)} removed"
            continue
        if p.get("required", True) is True and q.get("required", True) is not True:
            yield f"{CANARY}: placement {_safe(pid)} no longer required"
        for key in ("provider", "provider_host"):
            if q.get(key) is not None and q.get(key) != p.get(key):
                yield (f"{CANARY}: placement {_safe(pid)} {key} added or changed:"
                       " it may now go there")
    for eid, e in _by_id(old, "mock", "endpoint").items():
        g = _by_id(new, "mock", "endpoint").get(eid)
        if g is None:
            yield f"{CANARY}: endpoint {_safe(eid)} removed"
            continue
        if e.get("tool") is not None and g.get("tool") != e.get("tool"):
            yield (f"{CANARY}: endpoint {_safe(eid)} tool removed or changed:"
                   " its unmediated calls go unseen")
        if set(g.get("credential_fields") or []) - set(e.get("credential_fields") or []):
            yield f"{CANARY}: endpoint {_safe(eid)} accepts its credentials in more fields"
    old_mock, new_mock = old.get("mock") or {}, new.get("mock") or {}
    for name, fields in (new_mock.get("credential_fields") or {}).items():
        if set(fields) - set((old_mock.get("credential_fields") or {}).get(name) or []):
            yield f"{CANARY}: built-in endpoint {_safe(name)} accepts credentials in more fields"
    if new_mock.get("tool_calls") == "none" != old_mock.get("tool_calls"):
        yield f"{CANARY}: mock tool_calls set to none: the model calls no tool"


ISOLATION_RE = re.compile(r"(?:^|[\s{,])require-isolation:\s*[\"']?true\b")


def isolated(text):
    """The workflow sets require-isolation: true on a line that is not a comment."""
    return any(ISOLATION_RE.search(_uncomment(line)) for line in (text or "").splitlines())


def at_base(repo, ref, path):
    r = subprocess.run(["git", "-C", str(repo), "show", f"{ref}:{path}"],
                       capture_output=True, check=False)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def check_base(repo, ref, raw, config_ok, docs, texts, out):
    r = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet",
                        f"{ref}^{{commit}}"], capture_output=True, check=False)
    if r.returncode:
        raise InputError(f"--base {ref}: not a commit in {repo}")
    old = at_base(repo, ref, CANARY)
    if old is not None and config_ok:
        try:
            out.watch_less += diff_config(tomllib.loads(old), raw or {})
        except (tomllib.TOMLDecodeError, TypeError, AttributeError):
            out.watch_less.append(f"{CANARY}: the base version is not TOML; compare it by hand")
    old = at_base(repo, ref, SURFACES)
    if old is not None and (SURFACES in docs or texts[SURFACES] is None):
        try:
            out.watch_less += diff_surfaces(parse_yaml(old), docs.get(SURFACES), SURFACES)
        except (Refusal, TypeError, AttributeError):
            out.watch_less.append(
                f"{SURFACES}: the base version does not parse; compare it by hand")
    old = at_base(repo, ref, WORKFLOW)
    if isolated(old) and not isolated(texts[WORKFLOW]):
        out.watch_less.append(f"{WORKFLOW}: require-isolation: true removed")


# --- the run -------------------------------------------------------------------

class Outcome:
    def __init__(self):
        self.refused, self.unchecked, self.watch_less, self.checked = [], [], [], []

    def result(self):
        for items, name, code in ((self.refused, "refused", 1), (self.unchecked, "incomplete", 3),
                                  (self.watch_less, "admitted, needs sign-off", 4)):
            if items:
                return name, code
        return "admitted", 0

    def render(self):
        lines = [f"onboard-check (weir): {self.result()[0]}"]
        for title, items in (("Refused", self.refused), ("Not checked", self.unchecked),
                             ("Watches less (needs explicit sign-off)", self.watch_less)):
            if items:
                lines += ["", f"{title}:"] + [f"- {i}" for i in items]
        return "\n".join(lines + ["", "Checked: " + "; ".join(self.checked)]) + "\n"


def _read(path):
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        raise InputError(f"cannot read {path}") from None


def run(args):
    repo, out = args.repo, Outcome()
    texts = {p: _read(repo / p) for p in DRAFTS}
    present = [p for p in DRAFTS if texts[p] is not None]
    if not present:
        raise InputError(f"no draft in {repo}: expected one of {', '.join(DRAFTS)}")
    for p in present:
        out.refused += scan_values(p, texts[p])
    raw, config_ok = None, texts[CANARY] is None
    if texts[CANARY] is not None:
        try:
            raw = tomllib.loads(texts[CANARY])
            check_config(raw)
            config_ok = True
        except tomllib.TOMLDecodeError:
            out.refused.append(f"schema: {CANARY} is not valid TOML")
        except Refusal as e:
            out.refused.append(f"schema: {CANARY}: {e}")
    flow_ids = set(_by_id(raw, "flow"))
    docs = {}
    for p in (SURFACES, PROPOSED):
        if texts[p] is not None:
            try:
                doc = parse_yaml(texts[p])
                check_surfaces(doc, p, repo, flow_ids)
                docs[p] = doc
            except Refusal as e:
                out.refused.append(f"schema: {e}" if str(e).startswith(p) else f"schema: {p}: {e}")
    approved = docs.get(SURFACES, {}).get("status") == "approved"
    if PROPOSED in docs:
        if not approved:
            out.refused.append(f"schema: {PROPOSED}: written only beside an approved {SURFACES}")
        if docs[PROPOSED]["status"] != "proposed":
            out.refused.append(f"schema: {PROPOSED}: status must be proposed")
        if approved:
            out.watch_less += (f"{i} (never applied)" for i in
                               diff_surfaces(docs[SURFACES], docs[PROPOSED], PROPOSED, False))
    out.checked.append(f"values in {len(present)} file(s)")
    out.checked.append("schema of " + (", ".join(p for p in present if p != WORKFLOW) or "none"))
    if texts[WORKFLOW] is not None:
        try:
            out.refused += [f"workflow: {WORKFLOW}: {w}"
                            for w in check_workflow(parse_yaml(texts[WORKFLOW]))]
        except Refusal:
            out.unchecked.append(f"workflow: {WORKFLOW}: YAML outside the subset the check reads;"
                                 " check its trigger, checkout and require-isolation by hand")
        else:
            out.checked.append(f"workflow rules of {WORKFLOW}")

    high = []
    for p in (SURFACES, PROPOSED):
        high += [s for s in docs.get(p, {}).get("surfaces", [])
                 if classes(s) & {1, 2, 3} and s.get("kind") != "store" and s not in high]
    judge = load_report(args.report) if args.report else None
    traced = args.trace and (raw is not None or texts[CANARY] is None)
    shapes, mask = load_traces(args.trace, args.core, flow_ids) if traced else ({}, None)
    for flow, rep in sorted(shapes.items()):
        if rep["unread"]:
            out.unchecked.append(
                f"reach: flow {_safe(flow)}: {len(rep['unread'])} trace input(s) not read")
    for s in high:
        check_reach(s, _by_id(raw, "placement"), judge, shapes, mask, out)
    out.checked.append(f"reach of {len(high)} class 1-3 surface(s)")

    if args.base:
        check_base(repo, args.base, raw, config_ok, docs, texts, out)
        out.checked.append(f"watch-less against {args.base}")
    else:
        out.checked.append("watch-less within the drafts only (no --base)")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="onboard_check.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", type=Path, default=Path("."), help="the agent's repository")
    ap.add_argument("--base", help="the base commit to compare for watch-less drafts")
    ap.add_argument("--report", type=Path, help="weir-run's JSON report of the calibration run")
    ap.add_argument("--trace", action="append", default=[], metavar="FLOW=FILE",
                    help="a calibration trace or model-call log of one flow; repeatable")
    ap.add_argument("--core", type=Path, default=CORE, help="onboard-core's scripts directory")
    args = ap.parse_args(argv)
    try:
        out = run(args)
    except InputError as e:
        sys.stderr.write(f"onboard-check: {e}\n")
        return 2
    except Exception as e:  # a fault of the check: exit 2, never 1; no text that could hold a value
        sys.stderr.write(f"onboard-check: the check failed ({type(e).__name__})\n")
        return 2
    sys.stdout.write(out.render())
    return out.result()[1]


if __name__ == "__main__":
    sys.exit(main())
