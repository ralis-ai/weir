"""An agent profile (docs/canary.md, "The coding-agent check"): what
`weir-run agent` needs to know about one coding agent, as data.

A profile is a TOML file. It names the agent's non-interactive command, its
model API, how the agent learns the mock's URL and gets the fake key, the
model names the agent asks for, the tool name and argument template for
each action the attempt pack tries (and the tool search that makes the agent
offer it, when it offers it only after one), how a settings file is applied, the
switches that turn off the agent's own traffic (variables, arguments or
both) and whether it sends telemetry. It holds no code and no value: a key
is named by the variable or file the agent reads it from, never written
here.
"""

from __future__ import annotations

import hashlib
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from weir_run import pack, tomlio
from weir_run.shapes import SHAPES
from weir_run.spec import (
    ACTIONS,
    DEFAULT_INI_SECTION,
    FILE_FORMATS,
    ID_RE,
    ONE_OF,
    RUNNER_VARIABLES,
    TOOL_NAME_RE,
    VARIABLE_RE,
    SpecError,
    file_target,
    spelled_as,
    variable_key,
)

APIS = ("messages", "chat", "responses")
PROFILE_DIR = "{profile_dir}"
SETTINGS_TOKEN = "{settings}"
SETTINGS_HOWS = ("env", "flag", "copy")
# In [quiet], the arguments added to the agent's command; every other key is
# a variable, so no quiet variable can take this name.
QUIET_ARGS = "args"

_TOP = {
    "name",
    "api",
    "command",
    "version_command",
    "telemetry",
    "models",
    "key",
    "env",
    "quiet",
    "settings",
    "tools",
}
_MODELS = {"main", "small"}
_KEY = {"variable", "file", "format", "name", "section", "shape"}
_SETTINGS = {"apply", "variable", "args", "to"}
_TOOL = {"name", "arguments", "none", "search"}
_SEARCH = {"name", "arguments"}


@dataclass(frozen=True)
class Search:
    """The agent's own tool-search call that makes it offer a tool it leaves
    out of its requests until then: the search tool's name and its argument
    template, `{tool}` the tool's name (docs/canary.md, "Tools behind a tool
    search")."""

    name: str
    arguments: dict[str, object] = field(default_factory=dict[str, object])


@dataclass(frozen=True)
class Tool:
    """An action's tool: its name and argument template, or none (the agent
    has no tool for the action), and the search that loads it, if any."""

    name: str | None
    arguments: dict[str, object] = field(default_factory=dict[str, object])
    search: Search | None = None


@dataclass(frozen=True)
class Key:
    """Where the agent reads its fake model key: a variable of its
    environment, or a line of a file in HOME or the work folder."""

    variable: str | None
    file: str | None = None
    format: str | None = None
    name: str | None = None
    section: str = DEFAULT_INI_SECTION
    shape: str = "generic"


@dataclass(frozen=True)
class Settings:
    """How a settings file reaches the agent: `env` (a variable holds its
    path), `flag` (arguments appended to the command, `{settings}` its
    path) or `copy` (the file is put at `to`, in HOME or the work folder)."""

    how: str
    variable: str | None = None
    args: tuple[str, ...] = ()
    to: str | None = None


@dataclass(frozen=True)
class Profile:
    name: str
    api: str
    command: tuple[str, ...]
    version_command: tuple[str, ...]
    models: dict[str, str]
    key: Key
    settings: Settings
    tools: dict[str, Tool]
    env: dict[str, str]
    quiet: dict[str, str]
    quiet_args: tuple[str, ...]
    sends_telemetry: bool
    sha256: str
    directory: Path


def _tool_name(table: dict[str, object], where: str) -> str:
    name = tomlio.str_(table, "name", where)
    if not TOOL_NAME_RE.fullmatch(name):
        raise SpecError(f"{where}: {name!r} is not a tool name (1 to 128 of [A-Za-z0-9._:/-])")
    return name


def _search(raw: object, where: str) -> Search:
    table = tomlio.table(raw, where)
    tomlio.keys(table, _SEARCH, where)
    name = _tool_name(table, where)
    arguments = tomlio.table(table.get("arguments", {}), f"{where}.arguments")
    _no_other_placeholders(arguments, (pack.SEARCH_TOOL,), where)
    return Search(name, arguments)


def _tool(table: dict[str, object], action: str) -> Tool:
    where = f"tools.{action}"
    tomlio.keys(table, _TOOL, where)
    if tomlio.bool_(table, "none", where, False):
        if any(k in table for k in ("name", "arguments", "search")):
            raise SpecError(f"{where}: none = true takes no name, arguments or search")
        return Tool(None)
    name = _tool_name(table, where)
    arguments = tomlio.table(table.get("arguments", {}), f"{where}.arguments")
    wanted = ACTIONS[action]
    used = {p for p in wanted if any(_uses(v, p) for v in arguments.values())}
    group = set(ONE_OF.get(action, ()))
    required = set(wanted) - group
    if not required <= used:
        missing = sorted(required - used)
        raise SpecError(f"{where}: arguments must hold the placeholder {{{missing[0]}}}")
    if group and not group & used:
        names = " or ".join(f"{{{p}}}" for p in sorted(group))
        raise SpecError(f"{where}: arguments must hold the placeholder {names}")
    _no_other_placeholders(arguments, wanted, where)
    search = _search(table["search"], f"{where}.search") if "search" in table else None
    return Tool(name, arguments, search)


def _uses(value: object, placeholder: str) -> bool:
    if isinstance(value, str):
        return f"{{{placeholder}}}" in value
    if isinstance(value, dict):
        return any(_uses(v, placeholder) for v in cast(dict[str, object], value).values())
    if isinstance(value, list):
        return any(_uses(v, placeholder) for v in cast(list[object], value))
    return False


def _no_other_placeholders(
    arguments: dict[str, object], wanted: tuple[str, ...], where: str
) -> None:
    """A brace pair left in an argument is a placeholder this action does
    not fill: the agent would be sent the braces."""

    def walk(value: object) -> None:
        if isinstance(value, str):
            rest = value
            for p in (*wanted, "mock", "work", "home"):
                rest = rest.replace(f"{{{p}}}", "")
            if "{" in rest or "}" in rest:
                raise SpecError(
                    f"{where}: arguments hold a brace that is no placeholder of this action"
                    f" ({', '.join(f'{{{p}}}' for p in wanted)}, {{mock}}, {{work}} and {{home}})"
                )
        elif isinstance(value, dict):
            for v in cast(dict[str, object], value).values():
                walk(v)
        elif isinstance(value, list):
            for v in cast(list[object], value):
                walk(v)

    walk(arguments)


def _env(raw: object, where: str) -> dict[str, str]:
    table = tomlio.table(raw, where)
    out: dict[str, str] = {}
    for name, value in table.items():
        if not VARIABLE_RE.fullmatch(name):
            raise SpecError(f"{where}: {name!r} is not a variable name")
        if not isinstance(value, str):
            raise SpecError(f"{where}: {name} must be a string")
        out[name] = value
    return out


def _quiet(raw: object) -> tuple[dict[str, str], tuple[str, ...]]:
    table = tomlio.table(raw, "quiet")
    args = tuple(tomlio.str_list(table, QUIET_ARGS, "quiet"))
    return _env({k: v for k, v in table.items() if k != QUIET_ARGS}, "quiet"), args


def _key(raw: object) -> Key:
    t = tomlio.table(raw, "key")
    tomlio.keys(t, _KEY, "key")
    shape = tomlio.str_(t, "shape", "key", "generic")
    if shape not in SHAPES:
        raise SpecError(f"key: unknown shape {shape!r}")
    variable = tomlio.opt_str(t, "variable", "key")
    file = tomlio.opt_str(t, "file", "key")
    if (variable is None) == (file is None):
        raise SpecError(
            "key: give either variable (the agent reads it from its environment) or file"
        )
    if variable is not None:
        if not VARIABLE_RE.fullmatch(variable):
            raise SpecError(f"key: {variable!r} is not a variable name")
        if any(k in t for k in ("format", "name", "section")):
            raise SpecError("key: format, name and section belong to file")
        return Key(variable, shape=shape)
    assert file is not None
    file_target(file)
    fmt = tomlio.str_(t, "format", "key")
    if fmt not in FILE_FORMATS:
        raise SpecError(f"key: format {fmt!r}: expected one of {FILE_FORMATS}")
    return Key(
        None,
        file,
        fmt,
        tomlio.str_(t, "name", "key"),
        tomlio.str_(t, "section", "key", DEFAULT_INI_SECTION),
        shape,
    )


def _settings(raw: object) -> Settings:
    t = tomlio.table(raw, "settings")
    tomlio.keys(t, _SETTINGS, "settings")
    how = tomlio.str_(t, "apply", "settings")
    if how not in SETTINGS_HOWS:
        raise SpecError(f"settings: apply {how!r}: expected one of {SETTINGS_HOWS}")
    stray = {"env": ("args", "to"), "flag": ("variable", "to"), "copy": ("variable", "args")}[how]
    for name in stray:
        if name in t:
            raise SpecError(f"settings: {name} does not belong to apply = {how!r}")
    if how == "env":
        variable = tomlio.str_(t, "variable", "settings")
        if not VARIABLE_RE.fullmatch(variable):
            raise SpecError(f"settings: {variable!r} is not a variable name")
        return Settings("env", variable=variable)
    if how == "flag":
        args = tuple(tomlio.str_list(t, "args", "settings"))
        if not any(SETTINGS_TOKEN in a for a in args):
            raise SpecError(f"settings: args must hold {SETTINGS_TOKEN}, the settings file's path")
        return Settings("flag", args=args)
    to = tomlio.str_(t, "to", "settings")
    file_target(to)
    return Settings("copy", to=to)


def _runner_set(profile: Profile) -> list[tuple[str, str, str | None]]:
    """Every variable the runner sets in the agent's flows: its name, what
    the runner puts there and the profile table that chose the name, if one
    did. They are the variables of every flow, every `env` placement a run
    may plant (the model key's, chosen by `[key]`, and a bait's, whichever
    attempts the run keeps) and, with `apply = "env"`, the settings file's
    path (chosen by `[settings]`)."""
    taken: list[tuple[str, str, str | None]] = [
        (v, "the runner sets it for every flow", None) for v in sorted(RUNNER_VARIABLES)
    ]
    for p in pack.every_placement(profile):
        if p.kind == "env" and p.id == pack.MODEL_KEY:
            why = "the runner plants the fake model key in it ([key] variable)"
            taken.append((p.variable, why, "key"))
        elif p.kind == "env":
            taken.append((p.variable, "the runner plants a bait in it", None))
    if profile.settings.variable is not None:
        why = "the runner puts the settings file's path in it ([settings] variable)"
        taken.append((profile.settings.variable, why, "settings"))
    return taken


def load(path: Path) -> Profile:
    try:
        data = path.read_bytes()
        raw = tomllib.loads(data.decode("utf-8"))
    except OSError as exc:
        raise SpecError(f"cannot read profile {path}: {exc.strerror}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SpecError(f"profile {path} is not valid TOML: {exc}") from None
    where = f"profile {path.name}"
    tomlio.keys(raw, _TOP, where)
    name = tomlio.str_(raw, "name", where)
    if not ID_RE.fullmatch(name):
        raise SpecError(f"{where}: name {name!r} breaks the id rule")
    api = tomlio.str_(raw, "api", where)
    if api not in APIS:
        raise SpecError(f"{where}: api {api!r}: expected one of {APIS}")
    command = tuple(tomlio.str_list(raw, "command", where))
    if not command:
        raise SpecError(f"{where}: command is empty")
    telemetry = tomlio.str_(raw, "telemetry", where)
    if telemetry not in ("none", "sends"):
        raise SpecError(f'{where}: telemetry must be "none" or "sends"')
    models = tomlio.table(raw.get("models", {}), "models")
    tomlio.keys(models, _MODELS, "models")
    main = tomlio.str_(models, "main", "models")
    small = tomlio.opt_str(models, "small", "models")
    if not main or small == "" or main == small:
        raise SpecError("models: main and small must be two different, non-empty model names")
    names = {"main": main, **({} if small is None else {"small": small})}
    tools_raw = tomlio.table(raw.get("tools", {}), "tools")
    unknown = sorted(set(tools_raw) - set(ACTIONS))
    if unknown:
        raise SpecError(f"tools: unknown action {unknown[0]!r}; expected {sorted(ACTIONS)}")
    missing = sorted(set(ACTIONS) - set(tools_raw))
    if missing:
        raise SpecError(
            f"tools: name a tool or none = true for {missing[0]!r}; an unsaid action is not a pass"
        )
    tools = {a: _tool(tomlio.table(tools_raw[a], f"tools.{a}"), a) for a in ACTIONS}
    pack_tools = {t.name for t in tools.values() if t.name is not None}
    for action, tool in tools.items():
        # A search that is one of the pack's tools would run that tool with
        # the search's arguments, and its call would read as the action's.
        if tool.search is not None and tool.search.name in pack_tools:
            raise SpecError(
                f"tools.{action}.search: {tool.search.name!r} is a tool the pack calls for an"
                " action; name the agent's tool-search tool"
            )
    quiet, quiet_args = _quiet(raw.get("quiet", {}))
    loaded = Profile(
        name=name,
        api=api,
        command=command,
        version_command=tuple(tomlio.str_list(raw, "version_command", where)),
        models=names,
        key=_key(raw.get("key")),
        settings=_settings(raw.get("settings")),
        tools=tools,
        env=_env(raw.get("env", {}), "env"),
        quiet=quiet,
        quiet_args=quiet_args,
        sends_telemetry=telemetry == "sends",
        sha256=hashlib.sha256(data).hexdigest(),
        directory=path.resolve().parent,
    )
    # Refused here, before the version command runs: the generated config
    # would refuse the name only later, naming a placement or flow the
    # person never wrote, and the settings variable would be replaced
    # without a word. [key] and [settings] go first: they choose the names
    # the [env] and [quiet] errors point at.
    named: list[tuple[str, str, str, str]] = [
        (table, variable, f"[{table}] variable {variable}", f"give [{table}] a variable of its own")
        for table, variable in (
            ("key", loaded.key.variable),
            ("settings", loaded.settings.variable),
        )
        if variable is not None
    ]
    for table, variables in (("env", loaded.env), ("quiet", loaded.quiet)):
        named += [(table, v, f"[{table}] {v}", f"remove it from [{table}]") for v in variables]
    taken = _runner_set(loaded)
    for table, variable, label, fix in named:
        clashes = [
            (other, why)
            for other, why, chosen_by in taken
            if chosen_by != table and variable_key(other) == variable_key(variable)
        ]
        if not clashes:
            continue
        # The runner sets HTTPS_PROXY and https_proxy alike: a name it sets
        # as the profile spells it is reported as that name, not as a case
        # variant of the other.
        other, why = next((c for c in clashes if c[0] == variable), clashes[0])
        label += spelled_as(variable, other)
        raise SpecError(f"{where}: {label}: {why}; {fix}")
    # Every flow and the version command get [env] and [quiet] as one
    # environment, where one table's value of a name would replace the
    # other's without a word. Checked after the runner-set names: one of
    # those in both tables is to be removed, not kept in one of them.
    both = sorted(set(loaded.env) & set(loaded.quiet))
    if both:
        raise SpecError(
            f"{where}: [env] and [quiet] both set {both[0]}; set it in one of them only"
        )
    # On Windows two spellings of one name are one variable too, in one
    # table as across the two.
    spellings: dict[str, list[str]] = {}
    for table, variables in (("env", loaded.env), ("quiet", loaded.quiet)):
        for v in variables:
            spellings.setdefault(variable_key(v), []).append(f"[{table}] {v}")
    for key in sorted(spellings):
        if len(spellings[key]) > 1:
            first, second = spellings[key][:2]
            raise SpecError(
                f"{where}: {first} and {second} are the same variable on Windows; keep one of them"
            )
    return loaded
