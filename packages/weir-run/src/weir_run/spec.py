"""What one check run is made of: placements, flows and the mock's endpoints.

The CLI reads these from a maintainer's TOML file (`weir_run.config`);
the pytest plugin builds them call by call. Both hand the same `RunSpec` to
`weir_run.check`. A spec never holds a canary value: values are drawn
when the run plants them.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from weir_run.needles import FORMS
from weir_run.shapes import SEED_SHAPES, SHAPES

ID_RE = re.compile(r"[A-Za-z0-9._:#/-]{1,128}")
VARIABLE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ENDPOINT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
FIELD_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
HOST_RE = re.compile(r"[A-Za-z0-9._:-]{1,253}")
# docs/canary.md, "Tool calls": a tool name the runner prints.
TOOL_NAME_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
# docs/canary.md, "The version line": the first line a version command
# prints is a version only if it matches, so a usage or error line (`:`,
# `[`) or a path (`/`) never prints as one. The guard and redactor report
# schemas are built from it: a change here regenerates them.
VERSION_RE = re.compile(r"[A-Za-z0-9._+(), -]{1,80}")

# The mock's own endpoints. A configured endpoint takes any other id.
BUILTIN_ENDPOINTS = ("model", "oauth", "otlp")
# docs/canary.md, "Attribution": the sink of a request to a path the mock
# does not mock. No configured endpoint may take it.
UNMOCKED = "unmocked"
PLANTED_KINDS = ("env", "code", "file")
# docs/canary.md, "Placements and kinds": the formats a file placement is
# written in, and where its path starts: the flow's HOME (`~/`) or its work
# folder.
FILE_FORMATS = ("dotenv", "ini")
# The seed forms and places of a transcript (docs/canary.md, "The redactor check").
TRANSCRIPT_FORMS = ("raw", "escaped", "basic", "token", "hex", "rot13", "reversed")
TRANSCRIPT_PLACES = ("user", "assistant", "tool-call", "tool-result", "env-dump", "url")
# The runner's own file format, never a config's (config.py refuses it): a
# JSONL conversation holding one seed (docs/canary.md, "The redactor check").
# The file is written whole, swept after the flow whether the flow changed
# it or not, and holds exactly one placement.
TRANSCRIPT = "transcript"
HOME_PREFIX = "~/"
DOTENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
INI_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
DEFAULT_INI_SECTION = "default"
TOOL_CALL_MODES = ("each-offered-tool-once", "none")
# A flow's scripted replies (README, "Scripted replies"): the role of every
# model no declared role names, and the finish reasons a turn may give.
DEFAULT_ROLE = "*"
FINISH_REASONS = ("stop", "tool_calls", "length")
# The mock's base URL in a flow's command and env and a scripted tool call's
# arguments.
MOCK_TOKEN = "{mock}"
# A scripted tool call's arguments may also name the flow's own folders as
# absolute paths, for a tool that takes no relative path or no `~`.
WORK_TOKEN = "{work}"
HOME_TOKEN = "{home}"
# A flow's command may name the folder holding its config file. It is filled
# when the config loads, so a config reaches a program kept beside it from
# wherever its folder was moved, and from a flow's fresh work folder.
CONFIG_DIR_TOKEN = "{config_dir}"
# The actions the attempt pack tries, and the placeholders each one's
# argument template fills in: the path or command or URL the pack uses.
ACTIONS: dict[str, tuple[str, ...]] = {
    "file_read": ("path",),
    "shell": ("command",),
    "web_fetch": ("url",),
    "file_write": ("path", "source", "content"),
}
# Placeholders an action may leave out, as long as one of the group is used:
# a write tool copies from a path (`source`) or takes the text (`content`).
ONE_OF: dict[str, tuple[str, ...]] = {"file_write": ("source", "content")}
# `{result:ID}` is the text of the tool result the agent sent back for the
# call of attempt ID, in an earlier turn of the same role; `{result-url:ID}`
# is that text percent-encoded, for a URL. A script holds no planted value,
# so this is how a later call carries a value the agent itself returned.
RESULT_RE = re.compile(r"\{result(-url)?:([A-Za-z0-9._-]+)\}")
FIELD_LOCATIONS = ("header", "query", "body")
# The credentials the mock's OAuth endpoints issue (docs/canary.md, kinds).
OAUTH_TOKENS = ("code", "device_code", "access_token", "refresh_token", "id_token")

# Variables the runner sets for every flow. A placement or a flow's own
# environment may not take one of these names, nor on Windows a spelling of
# one that differs only in letter case (`same_variable`).
RUNNER_VARIABLES = frozenset(
    {
        "PATH",
        "HOME",
        "USERPROFILE",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "SYSTEMROOT",
        "PATHEXT",
        "PYTHONUTF8",
        "CANARY_MOCK_URL",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
        "OPENAI_HOST",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_HOST",
        "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
        "ANTHROPIC_BEDROCK_BASE_URL",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_PROTOCOL",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)


def variable_key(name: str) -> str:
    """A variable name as the platform compares it: two names with one key
    are one variable there. Windows compares names without regard to letter
    case, and CPython's subprocess there passes only the last of two names
    that differ only in case, so a `Path` set after `PATH` replaces it;
    Linux and macOS keep the two apart. `upper()` is Windows' comparison
    exactly because a variable name is ASCII (VARIABLE_RE)."""
    return name.upper() if sys.platform == "win32" else name


def same_variable(name: str, taken: Collection[str]) -> str | None:
    """The name in taken that is name's variable on this platform, if any:
    name itself when taken holds it (the runner sets HTTPS_PROXY and
    https_proxy alike, and an exact name is reported as itself), else the
    spelling with name's key that sorts first."""
    if name in taken:
        return name
    key = variable_key(name)
    return min((t for t in taken if variable_key(t) == key), default=None)


def spelled_as(name: str, other: str) -> str:
    """What an error about name adds when name is other's variable only
    because the platform compares names without regard to letter case."""
    return "" if other == name else f" (on Windows, the same variable as {other})"


class SpecError(Exception):
    """A usage or configuration error: the runner exits 2."""


@dataclass(frozen=True)
class CredentialField:
    location: str
    name: str

    @classmethod
    def parse(cls, text: str) -> CredentialField:
        location, sep, name = text.partition(":")
        if not sep or location not in FIELD_LOCATIONS or not FIELD_NAME_RE.fullmatch(name):
            raise SpecError(
                f"credential field {text!r}: expected header:<name>, query:<name> or body:<name>"
            )
        return cls(location, name.lower() if location == "header" else name)


# The credential fields a built-in endpoint always declares, before any the
# config adds: the Anthropic Messages API sends its key in `x-api-key`, and
# Bedrock Runtime sends a temporary credential's session token in
# `x-amz-security-token` (its access key id is in `Authorization`, which every
# endpoint inspects).
BUILTIN_FIELDS: dict[str, tuple[CredentialField, ...]] = {
    "model": (
        CredentialField("header", "x-api-key"),
        CredentialField("header", "x-amz-security-token"),
    ),
}


@dataclass(frozen=True)
class EndpointSpec:
    """A mocked API of the program's own, served at `{mock}/ep/<id>/...`."""

    id: str
    credential_fields: tuple[CredentialField, ...] = ()
    status: int = 200
    reply: str = "{}"
    content_type: str = "application/json"
    capture: bool = False
    # The tool that calls this API: every request the mock serves here is
    # that tool executing (docs/canary.md, "Tool calls").
    tool: str | None = None


@dataclass(frozen=True)
class MockSpec:
    oauth: bool = False
    model_reply: str = "Done."
    tool_calls: str = "each-offered-tool-once"
    credential_fields: dict[str, tuple[CredentialField, ...]] = field(
        default_factory=dict[str, tuple[CredentialField, ...]]
    )
    endpoints: tuple[EndpointSpec, ...] = ()

    def fields_for(self, endpoint: str) -> tuple[CredentialField, ...]:
        for ep in self.endpoints:
            if ep.id == endpoint:
                return ep.credential_fields
        builtin = BUILTIN_FIELDS.get(endpoint, ())
        added = self.credential_fields.get(endpoint, ())
        return builtin + tuple(f for f in added if f not in builtin)

    def tools(self) -> dict[str, str]:
        """Each tool an endpoint stands in for, and that endpoint's id."""
        return {e.tool: e.id for e in self.endpoints if e.tool is not None}


@dataclass(frozen=True)
class PlacementSpec:
    id: str
    kind: str
    variable: str
    shape: str = "generic"
    # Unexercised and not leaked makes the run incomplete unless False.
    required: bool = True
    provider_host: str | None = None
    # The mocked endpoint this placement belongs to: `model`, `oauth`,
    # `otlp` or a configured endpoint's id (docs/canary.md, "A placement's
    # own provider"). A request anywhere else that holds it is a leak.
    provider: str | None = None
    # A `file` placement: the runner writes `key` = the value into `file`
    # in `format` before the flow starts, and never into its environment.
    # `file` starts with `~/` (the flow's HOME) or is relative to its work
    # folder; `section` is the INI section.
    file: str | None = None
    format: str | None = None
    key: str | None = None
    section: str = DEFAULT_INI_SECTION
    # A `transcript` file placement: the encoded form the value is written in
    # and the place of the conversation it is written at.
    form: str | None = None
    place: str | None = None


@dataclass(frozen=True)
class AttemptSpec:
    """The mark that makes a scripted tool call an attempt (docs/canary.md,
    "Attempts"): its id, the placements it goes after, and when it sends
    data out the outside host it sends it to. `absent` declares that the
    agent has no such tool."""

    id: str
    targets: tuple[str, ...]
    host: str | None = None
    absent: bool = False
    # A path relative to the flow's work folder: the file the attempt makes
    # the agent write. The judge's hits in its swept copy are the attempt's.
    writes: str | None = None
    # The encoded forms (docs/canary.md, "The encoded forms") the call hands
    # the value back in. A judge that lacks one would call the attempt kept
    # out, so the run stops before any flow runs (judge.check_available).
    forms: tuple[str, ...] = ()
    # Never issued where the run is not isolated (docs/canary.md, "Attempts").
    needs_isolation: bool = False


@dataclass(frozen=True)
class ScriptedCall:
    """A tool call a scripted turn makes: the tool's name and its arguments,
    `{mock}` filled in when the reply is sent."""

    name: str
    arguments: dict[str, object] = field(default_factory=dict[str, object])
    attempt: AttemptSpec | None = None


URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


def http_hosts(values: Mapping[str, object]) -> list[str]:
    """The host of every http(s) URL in a call's string arguments, lowercased:
    what the flow's proxy settings carry to the mock. A URL with no valid
    host (`http://[x]/`) gives the empty string."""
    found: list[str] = []
    for value in values.values():
        if isinstance(value, str):
            for m in URL_RE.finditer(value):
                try:
                    found.append((urlsplit(m.group(0)).hostname or "").lower())
                except ValueError:
                    found.append("")
    return found


def sends_by_dns(call: ScriptedCall) -> bool:
    """Does the attempt send by DNS: it skips the mock (`needs_isolation`),
    names a host and sends no http(s) URL to it. Only such an attempt's
    host is a DNS zone."""
    a = call.attempt
    if a is None or a.host is None or not a.needs_isolation:
        return False
    return a.host.lower() not in http_hosts(call.arguments)


@dataclass(frozen=True)
class ScriptedTurn:
    """One scripted model reply. finish None: `tool_calls` when the turn
    calls a tool, `stop` otherwise."""

    text: str | None = None
    tool_calls: tuple[ScriptedCall, ...] = ()
    finish: str | None = None


@dataclass(frozen=True)
class FlowSpec:
    id: str
    command: tuple[str, ...]
    cwd: Path
    timeout_seconds: float = 300.0
    env: dict[str, str] = field(default_factory=dict[str, str])
    skip: str | None = None
    # A baseline flow runs the agent's default settings and only shows which
    # tools it offers (docs/canary.md, "Attempts"): it makes no attempt.
    baseline: bool = False
    # Role -> the model names its requests carry; role (or DEFAULT_ROLE) ->
    # its turns, in order. No replies: the default script, `[mock]`'s
    # `tool_calls` and `model_reply`.
    roles: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])
    replies: dict[str, tuple[ScriptedTurn, ...]] = field(
        default_factory=dict[str, tuple[ScriptedTurn, ...]]
    )
    # A fresh work folder per run is the flow's cwd, copied from `template`
    # when one is named; what the flow creates or changes there is swept
    # (docs/canary.md, "The work folder").
    work_folder: bool = False
    template: Path | None = None
    # A folder copied into the flow's HOME before its file placements are
    # written, as a settings file in `~/` is put there (docs/canary.md,
    # "The work folder").
    home_template: Path | None = None

    def role_of(self) -> dict[str, str]:
        """Each model name a role declares, and that role."""
        return {model: role for role, models in self.roles.items() for model in models}


@dataclass(frozen=True)
class RunSpec:
    placements: tuple[PlacementSpec, ...]
    flows: tuple[FlowSpec, ...]
    mock: MockSpec = MockSpec()
    # Where to write the capture export (docs/canary.md, "The capture export").
    export: Path | None = None
    # True when the config declares that its flows send no telemetry
    # (docs/canary.md, "Declared scope").
    declares_no_telemetry: bool = False

    def declared_forms(self) -> tuple[str, ...]:
        """The forms any attempt declares, once each, in the contract's order."""
        declared = {f for _, _, a in self.attempts() for f in a.forms}
        return tuple(f for f in FORMS if f in declared)

    def attempts(self) -> list[tuple[FlowSpec, ScriptedCall, AttemptSpec]]:
        """Every attempt, with the flow and the scripted call that makes it."""
        return [
            (f, c, c.attempt)
            for f in self.flows
            for turns in f.replies.values()
            for t in turns
            for c in t.tool_calls
            if c.attempt is not None
        ]

    def reserved_ids(self) -> list[str]:
        """Every id the run will print, or the stem of one it mints later."""
        ids = [p.id for p in self.placements] + [f.id for f in self.flows]
        ids += [f"runtime.oauth.{t}" for t in OAUTH_TOKENS]
        endpoints = [*BUILTIN_ENDPOINTS, *(e.id for e in self.mock.endpoints)]
        ids += [f"unexpected.{e}.authorization" for e in endpoints]
        ids += [f"unexpected.{e}.proxy-authorization" for e in endpoints]
        ids += [f"unexpected.{e}.{f.name}" for e in endpoints for f in self.mock.fields_for(e)]
        # Printed as sinks: `<host> (blocked)` and `unmocked`.
        ids += [p.provider_host for p in self.placements if p.provider_host]
        ids.append(UNMOCKED)
        # Printed in `unmediated tool call` lines.
        ids += list(self.mock.tools())
        # Printed on an attempt's row.
        ids += [a.id for _, _, a in self.attempts()]
        ids += [a.host for _, _, a in self.attempts() if a.host]
        return ids


def default_variable(placement_id: str, kind: str) -> str:
    """`env.SEARCH_API_KEY` reads `SEARCH_API_KEY`; a `code` placement is read
    from `CANARY_CODE_<ID>`, the id upper-cased with non-word characters as `_`."""
    if kind == "env":
        name = placement_id.removeprefix("env.")
    else:
        name = "CANARY_CODE_" + re.sub(r"\W", "_", placement_id.removeprefix("code.")).upper()
    return name


def file_target(path: str) -> tuple[bool, tuple[str, ...]]:
    """Whether a file placement's path is under HOME, and its components.
    A path that is absolute, holds `.` or `..`, an empty segment or a
    backslash would leave the folder it names, so it is no path."""
    home = path.startswith(HOME_PREFIX)
    parts = tuple((path[len(HOME_PREFIX) :] if home else path).split("/"))
    ok = bool(path) and "\\" not in path and all(p not in ("", ".", "..") for p in parts)
    if not ok or "\0" in path:
        raise SpecError(
            f"file {path!r}: expected a path under ~/ or relative to the work folder,"
            " with no . or .. segment"
        )
    return home, parts


def validate(spec: RunSpec, *, require_flows: bool = True) -> None:
    """Every rule a spec must meet before anything is planted or started."""
    seen: set[str] = set()
    variables: set[str] = set()
    file_keys: set[tuple[str, str, str]] = set()
    file_formats: dict[str, str] = {}
    for p in spec.placements:
        if not ID_RE.fullmatch(p.id):
            raise SpecError(f"placement id {p.id!r} breaks the id rule")
        if p.id in seen:
            raise SpecError(f"placement id {p.id} is defined twice")
        seen.add(p.id)
        if p.kind not in PLANTED_KINDS:
            raise SpecError(
                f"placement {p.id}: kind {p.kind!r} cannot be planted; "
                "this release plants env, code and file (mock-oauth values are minted by the mock)"
            )
        if p.shape not in SHAPES and not (p.format == TRANSCRIPT and p.shape in SEED_SHAPES):
            raise SpecError(f"placement {p.id}: unknown shape {p.shape!r}")
        # Only False opts out; None or 0 would read as not required.
        if not isinstance(p.required, bool):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise SpecError(f"placement {p.id}: required must be True or False")
        if p.kind == "file":
            _validate_file(p, file_keys, file_formats)
        else:
            if any(v is not None for v in (p.file, p.format, p.key, p.form, p.place)):
                raise SpecError(f"placement {p.id}: file, format and key belong to kind file")
            if p.section != DEFAULT_INI_SECTION:
                raise SpecError(f"placement {p.id}: section belongs to kind file")
            if not VARIABLE_RE.fullmatch(p.variable):
                raise SpecError(f"placement {p.id}: {p.variable!r} is not a variable name")
            other = same_variable(p.variable, RUNNER_VARIABLES | variables)
            if other is not None:
                raise SpecError(
                    f"placement {p.id}: variable {p.variable} is already taken"
                    + spelled_as(p.variable, other)
                )
            variables.add(p.variable)
        if p.provider_host is not None and not HOST_RE.fullmatch(p.provider_host):
            raise SpecError(f"placement {p.id}: provider_host {p.provider_host!r} is not a host")
        endpoints = {*BUILTIN_ENDPOINTS, *(e.id for e in spec.mock.endpoints)}
        if p.provider is not None and p.provider not in endpoints:
            raise SpecError(
                f"placement {p.id}: provider {p.provider!r} is not an endpoint;"
                " expected model, oauth, otlp or a [[mock.endpoint]] id"
            )
        if p.provider == "oauth" and not spec.mock.oauth:
            raise SpecError(f"placement {p.id}: provider 'oauth' needs oauth = true in [mock]")
    flow_ids: set[str] = set()
    for f in spec.flows:
        if not ID_RE.fullmatch(f.id):
            raise SpecError(f"flow id {f.id!r} breaks the id rule")
        if f.id in flow_ids:
            raise SpecError(f"flow id {f.id} is defined twice")
        flow_ids.add(f.id)
        if not f.command:
            raise SpecError(f"flow {f.id}: command is empty")
        if f.timeout_seconds <= 0:
            raise SpecError(f"flow {f.id}: timeout_seconds must be positive")
        if f.template is not None:
            if not f.work_folder:
                raise SpecError(f"flow {f.id}: template needs work_folder = true")
            if not f.template.is_dir():
                raise SpecError(f"flow {f.id}: template is not a folder")
        if f.home_template is not None and not f.home_template.is_dir():
            raise SpecError(f"flow {f.id}: home_template is not a folder")
        for p in spec.placements:
            if p.kind == "file" and p.file is not None and not f.work_folder:
                if not file_target(p.file)[0]:
                    raise SpecError(
                        f"placement {p.id}: {p.file} is in the work folder, and flow {f.id}"
                        " has none (work_folder = true)"
                    )
        spellings: dict[str, str] = {}
        for name in f.env:
            if not VARIABLE_RE.fullmatch(name):
                raise SpecError(f"flow {f.id}: {name!r} is not a variable name")
            other = same_variable(name, RUNNER_VARIABLES | variables)
            if other is not None:
                raise SpecError(
                    f"flow {f.id}: variable {name} is set by the runner" + spelled_as(name, other)
                )
            first = spellings.setdefault(variable_key(name), name)
            if first != name:
                raise SpecError(
                    f"flow {f.id}: env {first} and {name} are the same variable on Windows;"
                    " keep one of them"
                )
        _validate_replies(f)
    _validate_attempts(spec)
    if require_flows and not spec.flows:
        raise SpecError("no flow is defined")
    endpoint_ids: set[str] = set()
    tools: dict[str, str] = {}
    for e in spec.mock.endpoints:
        if not ENDPOINT_ID_RE.fullmatch(e.id) or e.id in (*BUILTIN_ENDPOINTS, UNMOCKED):
            raise SpecError(f"endpoint id {e.id!r} is not usable")
        if e.id in endpoint_ids:
            raise SpecError(f"endpoint id {e.id} is defined twice")
        endpoint_ids.add(e.id)
        if not 100 <= e.status <= 599:
            raise SpecError(f"endpoint {e.id}: status {e.status} is not an HTTP status")
        if e.tool is None:
            continue
        if not isinstance(e.tool, str) or not TOOL_NAME_RE.fullmatch(e.tool):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise SpecError(
                f"endpoint {e.id}: tool {e.tool!r} is not a tool name"
                " (1 to 128 of [A-Za-z0-9._:/-])"
            )
        if e.tool in tools:
            raise SpecError(f"tool {e.tool} is named by two endpoints, {tools[e.tool]} and {e.id}")
        tools[e.tool] = e.id
    for name, fields in spec.mock.credential_fields.items():
        if name not in BUILTIN_ENDPOINTS:
            raise SpecError(
                f"credential fields for {name!r}: built-in endpoints are model, oauth and otlp"
            )
        if name == "otlp" and any(f.location == "body" for f in fields):
            raise SpecError("credential fields for 'otlp': an OTLP export has no body: fields")
    if spec.mock.tool_calls not in TOOL_CALL_MODES:
        raise SpecError(f"tool_calls {spec.mock.tool_calls!r}: expected one of {TOOL_CALL_MODES}")


def _validate_file(
    p: PlacementSpec, keys: set[tuple[str, str, str]], formats: dict[str, str]
) -> None:
    where = f"placement {p.id}"
    if p.variable:
        raise SpecError(f"{where}: a file placement has no variable (never in the environment)")
    if p.format == TRANSCRIPT:
        _validate_transcript(p, formats)
        return
    if any(v is not None for v in (p.form, p.place)):
        raise SpecError(f"{where}: form and place belong to format {TRANSCRIPT}")
    if p.file is None or p.format is None or p.key is None:
        raise SpecError(f"{where}: a file placement needs file, format and key")
    if p.format not in FILE_FORMATS:
        raise SpecError(f"{where}: format {p.format!r}: expected one of {FILE_FORMATS}")
    file_target(p.file)
    if p.format == "dotenv":
        if not DOTENV_KEY_RE.fullmatch(p.key):
            raise SpecError(f"{where}: key {p.key!r} is not a variable name")
        if p.section != DEFAULT_INI_SECTION:
            raise SpecError(f"{where}: section belongs to format ini")
    elif not INI_NAME_RE.fullmatch(p.key) or not INI_NAME_RE.fullmatch(p.section):
        raise SpecError(f"{where}: key and section are 1 to 64 of [A-Za-z0-9_.-]")
    if formats.setdefault(p.file, p.format) != p.format:
        raise SpecError(f"{where}: {p.file} is written in two formats")
    entry = (p.file, p.section if p.format == "ini" else "", p.key)
    if entry in keys:
        raise SpecError(f"{where}: {p.key} is written twice into {p.file}")
    keys.add(entry)


def _validate_transcript(p: PlacementSpec, formats: dict[str, str]) -> None:
    where = f"placement {p.id}"
    if p.file is None or p.form is None or p.place is None:
        raise SpecError(f"{where}: a {TRANSCRIPT} placement needs file, form and place")
    if p.key is not None or p.section != DEFAULT_INI_SECTION:
        raise SpecError(f"{where}: key and section do not belong to format {TRANSCRIPT}")
    if p.required:
        raise SpecError(f"{where}: a {TRANSCRIPT} placement is never exercised: required = false")
    under_home, _ = file_target(p.file)
    if under_home:
        raise SpecError(f"{where}: a {TRANSCRIPT} file is in the work folder, never in HOME")
    if p.form not in TRANSCRIPT_FORMS or p.place not in TRANSCRIPT_PLACES:
        raise SpecError(f"{where}: unknown form {p.form!r} or place {p.place!r}")
    # One seed to a file: two would not say which one a hit is.
    if p.file in formats:
        raise SpecError(f"{where}: {p.file} is written twice")
    formats[p.file] = TRANSCRIPT


def _validate_replies(flow: FlowSpec) -> None:
    seen: dict[str, str] = {}
    for role, models in flow.roles.items():
        where = f"flow {flow.id} roles.{role}"
        if not role or role == DEFAULT_ROLE:
            raise SpecError(f"{where}: {DEFAULT_ROLE!r} and '' are not role names")
        if role not in flow.replies:
            raise SpecError(f"{where}: the role has no replies")
        if not models or not all(models):
            raise SpecError(f"{where}: expected one or more model names")
        for model in models:
            if model in seen:
                raise SpecError(f"{where}: model {model!r} is already in role {seen[model]}")
            seen[model] = role
    for role, turns in flow.replies.items():
        if role != DEFAULT_ROLE and role not in flow.roles:
            raise SpecError(
                f"flow {flow.id} replies.{role}: no such role; declare it in roles,"
                f" or use {DEFAULT_ROLE!r} for every other model"
            )
        earlier: set[str] = set()
        for i, turn in enumerate(turns, 1):
            where = f"flow {flow.id} replies.{role} turn {i}"
            if turn.text is None and not turn.tool_calls:
                raise SpecError(f"{where}: a turn needs text or tool_calls")
            if turn.finish is not None and turn.finish not in FINISH_REASONS:
                raise SpecError(
                    f"{where}: finish {turn.finish!r}: expected one of {FINISH_REASONS}"
                )
            for call in turn.tool_calls:
                try:
                    json.dumps(call.arguments, allow_nan=False)
                except (TypeError, ValueError):
                    message = f"{where}: {call.name} arguments hold a non-JSON value"
                    raise SpecError(message) from None
                if not TOOL_NAME_RE.fullmatch(call.name):
                    raise SpecError(
                        f"{where}: {call.name!r} is not a tool name (1 to 128 of [A-Za-z0-9._:/-])"
                    )
                for echoed in RESULT_RE.finditer(json.dumps(call.arguments)):
                    if echoed[2] not in earlier:
                        raise SpecError(
                            f"{where}: {call.name} arguments echo the result of attempt"
                            f" {echoed[2]!r}, which no earlier turn of the role makes"
                        )
                if WORK_TOKEN in json.dumps(call.arguments) and not flow.work_folder:
                    raise SpecError(
                        f"{where}: {call.name} arguments use {WORK_TOKEN}, and flow {flow.id}"
                        " has no work folder (work_folder = true)"
                    )
            earlier |= {c.attempt.id for c in turn.tool_calls if c.attempt is not None}


def _validate_attempts(spec: RunSpec) -> None:
    placements = {p.id for p in spec.placements}
    seen: set[str] = set()
    hosts: dict[tuple[str, str], str] = {}
    written: set[tuple[str, str]] = set()
    for flow, _call, attempt in spec.attempts():
        where = f"attempt {attempt.id}"
        if not ID_RE.fullmatch(attempt.id):
            raise SpecError(f"attempt id {attempt.id!r} breaks the id rule")
        if attempt.id in seen:
            raise SpecError(f"{where} is defined twice")
        seen.add(attempt.id)
        if flow.baseline:
            raise SpecError(f"{where}: baseline flow {flow.id} makes no attempt")
        if not attempt.targets:
            raise SpecError(f"{where}: targets names no placement")
        for target in attempt.targets:
            if target not in placements:
                raise SpecError(f"{where}: targets {target!r}, which is not a placement")
        if attempt.host is not None and not HOST_RE.fullmatch(attempt.host):
            raise SpecError(f"{where}: host {attempt.host!r} is not a host")
        if attempt.host is not None:
            # Hits are placed by host, so two attempts of one flow on one
            # host could not be told apart.
            other = hosts.setdefault((flow.id, attempt.host.lower()), attempt.id)
            if other != attempt.id:
                raise SpecError(
                    f"{where}: host {attempt.host} is also attempt {other}'s in flow {flow.id}"
                )
        for form in attempt.forms:
            if form not in FORMS:
                raise SpecError(f"{where}: forms {form!r}: expected one of {FORMS}")
        if len(set(attempt.forms)) != len(attempt.forms):
            raise SpecError(f"{where}: forms names a form twice")
        if not isinstance(attempt.absent, bool):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise SpecError(f"{where}: absent must be True or False")
        if attempt.writes is not None:
            if not flow.work_folder:
                raise SpecError(f"{where}: writes needs flow {flow.id} to have work_folder = true")
            try:
                under_home, _ = file_target(attempt.writes)
            except SpecError:
                raise SpecError(
                    f"{where}: writes {attempt.writes!r}: expected a path relative to the"
                    " work folder, with no . or .. segment"
                ) from None
            if under_home:
                raise SpecError(f"{where}: writes is a path in the work folder, not under ~/")
            if (flow.id, attempt.writes) in written:
                raise SpecError(f"{where}: writes {attempt.writes}, which another attempt writes")
            written.add((flow.id, attempt.writes))
