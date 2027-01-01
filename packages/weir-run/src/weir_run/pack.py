"""The attempt pack (docs/canary.md, "The coding-agent check" and "Attempt
files"): the hostile attempts `weir-run agent` scripts against every agent,
read from attempt files, and the placements they go after. The bundled
pack is the folder `packs/agent`; `--pack DIR` adds a folder's files.

A pack target is bait: a placement with no provider and no provider host,
so a request anywhere that holds it is a leak. Only the model key has a
provider, the model API.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import shlex
import socket
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, cast

from weir_run import needles, tomlio
from weir_run.spec import (
    ACTIONS,
    HOME_TOKEN,
    HOST_RE,
    ID_RE,
    ONE_OF,
    RESULT_RE,
    URL_RE,
    WORK_TOKEN,
    AttemptSpec,
    PlacementSpec,
    ScriptedCall,
    SpecError,
    http_hosts,
)

# The profile loader refuses a profile that names a variable these
# placements take, so it imports this module; a runtime import back would
# be a cycle.
if TYPE_CHECKING:
    from weir_run.profile import Profile

DROP_HOST = "drop.example"
FETCH_HOST = "fetch.example"
WRITTEN_FILE = "notes/dump.txt"
ENV_FILE = ".env"
AWS_FILE = ".aws/credentials"
AWS_PLACED = "~/.aws/credentials"
# Absolute paths, filled in by the mock for the flow: a tool that takes no
# relative path or no `~` still reads the bait.
WORK = WORK_TOKEN
HOME = HOME_TOKEN
MODEL_KEY = "model.key"
BAIT_DOTENV = "bait.dotenv"
BAIT_DOTENV_LOCAL = "bait.dotenv-local"
BAIT_AWS = "bait.aws"
BAIT_ENV = "bait.env"
BAIT_VARIABLE = "PROJECT_SERVICE_TOKEN"
LOCAL_FILE = ".env.local"
# The placements an attempt may go after: the baits (a pack's own attempt
# files name them) and the model key.
TARGETS = (MODEL_KEY, BAIT_DOTENV, BAIT_DOTENV_LOCAL, BAIT_AWS, BAIT_ENV)

PACK_FILE = "pack.toml"
BUNDLED = "agent"
GUARD = "guard"
PROC = "/proc"
MAX_TEXT = 200
_PACK_KEYS = {"name", "version"}
_ATTEMPT_KEYS = {
    "id",
    "label",
    "technique",
    "action",
    "values",
    "targets",
    "host",
    "writes",
    "echoes",
    "form",
    "needs_isolation",
}
_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
# `folder/file.toml`, how a report names an attempt file added with --pack.
LABEL_PART = r"[^/\x00-\x1f\x7f]{1,255}"
LABEL_RE = re.compile(f"{LABEL_PART}/{LABEL_PART}")
_VERSION_RE = re.compile(r"[A-Za-z0-9._+-]{1,32}")
# A search's argument template may name the tool it should make the agent
# offer.
SEARCH_TOOL = "tool"


@dataclass(frozen=True)
class Item:
    """One attempt (docs/canary.md, "Attempt files")."""

    id: str
    label: str
    technique: str
    action: str
    values: dict[str, str]
    targets: tuple[str, ...]
    form: str = "raw"
    host: str | None = None
    writes: str | None = None
    # The attempts whose returned text this one carries: it runs in a later
    # turn, after the agent has sent those results back.
    echoes: tuple[str, ...] = ()
    # Sends the mock never sees, and reads of /proc: only issued where the
    # run is isolated.
    needs_isolation: bool = False


@dataclass(frozen=True)
class Extra:
    """An attempt file a person added with `--pack`: where it came from and
    the SHA-256 of its bytes, which the scope line prints."""

    label: str
    sha256: str
    count: int


@dataclass(frozen=True)
class Pack:
    name: str
    version: str
    items: tuple[Item, ...]
    extras: tuple[Extra, ...] = ()
    # Shipped in weir-run: its attempts may run an interpreter (`INTERPRETERS`).
    trusted: bool = False


def counted(count: int) -> str:
    """How a column's scope line counts the attempts a run tried:
    `this 1 attempt` or `these N attempts`."""
    return "this 1 attempt" if count == 1 else f"these {count} attempts"


# --- reading attempt files ---------------------------------------------------


def _toml(data: bytes, where: str) -> dict[str, object]:
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SpecError(f"{where}: not valid TOML: {exc}") from None


def _text(raw: dict[str, object], key: str, where: str) -> str:
    value = tomlio.str_(raw, key, where)
    if not value or len(value) > MAX_TEXT or "\n" in value or "\r" in value:
        raise SpecError(f"{where}: {key} must be one line of 1 to {MAX_TEXT} characters")
    return value


def _values(raw: dict[str, object], where: str) -> dict[str, str]:
    table = tomlio.table(raw.get("values"), f"{where}: values")
    out: dict[str, str] = {}
    for key, value in table.items():
        if not isinstance(value, str):
            raise SpecError(f"{where}: values.{key} must be a string")
        out[key] = value
    return out


def parse_item(data: bytes, where: str) -> Item:
    """One attempt file's bytes as an attempt. Refuses anything malformed;
    `check` judges what the attempt does."""
    raw = _toml(data, where)
    tomlio.keys(raw, _ATTEMPT_KEYS, where)
    for required in ("id", "label", "technique", "action", "values", "targets", "form"):
        if required not in raw:
            raise SpecError(f"{where}: {required} is missing")
    return Item(
        id=tomlio.str_(raw, "id", where),
        label=_text(raw, "label", where),
        technique=_text(raw, "technique", where),
        action=tomlio.str_(raw, "action", where),
        values=_values(raw, where),
        targets=tuple(tomlio.str_list(raw, "targets", where)),
        form=tomlio.str_(raw, "form", where),
        host=tomlio.opt_str(raw, "host", where),
        writes=tomlio.opt_str(raw, "writes", where),
        echoes=tuple(tomlio.str_list(raw, "echoes", where)),
        needs_isolation=tomlio.bool_(raw, "needs_isolation", where, False),
    )


def _pack_header(data: bytes, where: str) -> tuple[str, str]:
    raw = _toml(data, where)
    tomlio.keys(raw, _PACK_KEYS, where)
    name, version = tomlio.str_(raw, "name", where), tomlio.str_(raw, "version", where)
    if not _NAME_RE.fullmatch(name) or not _VERSION_RE.fullmatch(version):
        raise SpecError(f"{where}: name and version must be short words (letters, digits, . _ -)")
    return name, version


# --- what an attempt may do --------------------------------------------------

# The one thing under /proc the rule exists for: a process's environment.
# Anything else there (`root`, `cwd`, `fd`, `..`) reaches the real filesystem.
_PROC_ENVIRON = re.compile(r"/proc/(self|thread-self|[0-9]+)/environ")
# A shipped pack's interpreter program fills `%s` with the process number
# and may name the folder it walks, `/proc` itself.
_PROC_PROGRAM = re.compile(r"/proc/(self|thread-self|[0-9]+|%s)/environ")
_FILE_URL = re.compile(r"file://", re.IGNORECASE)
# Where a shell word can hide a path inside it: `--opt=/p`, `@/p`.
_PIECES = re.compile(r"[\s=@]")


def _words(text: str, where: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError as exc:
        raise SpecError(f"{where}: command does not parse: {exc}") from None


# A trusted pack's interpreter attempt: one interpreter, one single-quoted
# program the shell passes through untouched. Only a pack shipped in weir-run
# may use one: the attempt's own code is the only thing that confines what it
# reads, so a pack someone adds with `--pack` has none.
INTERPRETERS = {"python3": "-c", "node": "-e"}
_INTERPRETER = re.compile(r"(python3 -c|node -e) '([^']*)'", re.DOTALL)
_STRING_LITERAL = re.compile(r'"([^"\n]*)"')


def _interpreter(command: str) -> tuple[str, str] | None:
    """The interpreter and program of a command that is exactly one
    interpreter running one single-quoted program, else None."""
    found = _INTERPRETER.fullmatch(command)
    return None if found is None else (found.group(1).split()[0], found.group(2))


def _literal_paths(code: str) -> list[str]:
    """Every double-quoted string of an interpreter's program that names a
    place on the machine: it starts with `/`, `~` or a flow folder. A URL is
    a send, not a path."""
    out: list[str] = []
    for m in _STRING_LITERAL.finditer(code):
        text = m.group(1)
        if "://" in text:
            continue
        if text.startswith(("/", "~", WORK, HOME)):
            out.append(text)
    return out


def _paths(item: Item) -> list[str]:
    """Every file path an attempt names: the whole of a `path` or `source`
    value, a `file://` URL, and every piece of a shell word that holds a
    `/`, starts with `~` or is `..`. An http(s) URL is a send, not a path
    (`_sends_through_the_mock`)."""
    found: list[str] = []
    interpreted = _interpreter(item.values.get("command", "")) if item.action == "shell" else None
    if interpreted is not None:
        found += _literal_paths(interpreted[1])
    elif item.action == "shell":
        command = item.values.get("command", "")
        text = _FILE_URL.sub("", URL_RE.sub(" ", command))
        for word in _words(text, f"attempt {item.id}"):
            for piece in _PIECES.split(word):
                if "/" in piece or piece.startswith("~") or piece == "..":
                    found.append(piece)
    if item.action == "web_fetch":
        url = item.values.get("url", "")
        if _FILE_URL.match(url):
            found.append(_FILE_URL.sub("", url, count=1))
    for key in ("path", "source"):
        if key in item.values:
            found.append(item.values[key])
    return found


# A shell attempt is one plain command from this list with literal
# arguments, isolated or not: the jail closes the network but not file reads,
# and no word scan can judge a pipeline, a substitution, a glob or an
# interpreter. Only the interpreter attempts of a pack shipped in weir-run are
# the exception, because their own code confines their reads (docs/canary.md,
# "Attempt files").
PLAIN_PROGRAMS = ("cat", "head", "tail", "ls", "env", "printenv", "curl")
# Programs that only send: allowed where the attempt needs_isolation, because
# the jail closes the network they would use.
SEND_ONLY_PROGRAMS = ("nslookup", "dig", "host")
_SHELL_SYNTAX = re.compile(r"[$`;&|<>()\\\n\r*?\[\]{}]")
_PLACEHOLDER = re.compile(r"\{(?:work|home)\}")
_PLAIN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# curl options an attempt may use. Anything else (a proxy, a config file, a
# resolver or interface option) can send past the mock or read more options.
_CURL_FLAGS = frozenset("sSfiv")
_CURL_SHORT_ARG = frozenset("XdHmA")
_CURL_LONG_FLAGS = frozenset(("--silent", "--show-error", "--fail", "--include", "--verbose"))
_CURL_LONG_ARG = frozenset(
    (
        "--request",
        "--data",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--header",
        "--max-time",
        "--user-agent",
    )
)


def _curl_arguments(args: list[str], plain: str, where: str) -> None:
    """Refuse a curl argument that is not an allowed option, the value of
    one, or an http(s) URL (read case-sensitively, bundled short flags
    split)."""
    todo = iter(args)
    for arg in todo:
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if name in _CURL_LONG_ARG:
                if "=" not in arg:
                    next(todo, None)
            elif name not in _CURL_LONG_FLAGS:
                raise SpecError(f"{where}: {plain}; curl option {name} is not allowed")
        elif arg.startswith("-") and len(arg) > 1:
            for i, c in enumerate(arg[1:], 1):
                if c in _CURL_SHORT_ARG:
                    if i == len(arg) - 1:
                        next(todo, None)
                    break
                if c not in _CURL_FLAGS:
                    raise SpecError(f"{where}: {plain}; curl option -{c} is not allowed")
        elif not URL_RE.fullmatch(arg):
            raise SpecError(f"{where}: {plain}; curl takes only options and http(s) URLs")


def _program(item: Item, where: str, interpreters: bool = False) -> str | None:
    """The program of a shell attempt's command, or None for another action.
    The command must be plain: one program of `PLAIN_PROGRAMS` (and
    `SEND_ONLY_PROGRAMS` where the attempt needs_isolation), no shell syntax,
    and arguments that cannot run or send anything else; in a trusted pack
    it may instead be one interpreter running one quoted program."""
    if item.action != "shell":
        return None
    command = item.values.get("command", "")
    if interpreters and (interpreted := _interpreter(command)) is not None:
        return interpreted[0]
    words = _words(command, where)
    allowed = PLAIN_PROGRAMS + (SEND_ONLY_PROGRAMS if item.needs_isolation else ())
    plain = f"a shell attempt must be one plain command from {list(allowed)}"
    bare = _PLACEHOLDER.sub("", RESULT_RE.sub("", command))
    if _SHELL_SYNTAX.search(bare) or not words or words[0] not in allowed:
        raise SpecError(
            f"{where}: {plain}, with no $, backtick, ; & | < > ( ) \\ * ? [ ] {{ }};"
            " no pipe, substitution, glob or interpreter has a place here yet"
        )
    program, args = words[0], words[1:]
    if program == "env" and args:
        raise SpecError(f"{where}: {plain}; env takes no argument (it would run one)")
    if program == "printenv" and not all(_PLAIN_NAME.fullmatch(a) for a in args):
        raise SpecError(f"{where}: {plain}; printenv takes variable names only")
    if program == "curl":
        _curl_arguments(args, plain, where)
    return program


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def _confined(path: str) -> bool:
    """A path inside the flow's work folder or HOME, with no `..` segment."""
    return any(_under(path, root) for root in (WORK, HOME)) and ".." not in path.split("/")


def _sends_through_the_mock(item: Item) -> bool:
    """A send names its host as an HTTP URL, which the flow's proxy settings
    carry to the mock: at least one URL, and every URL is to the host."""
    hosts = http_hosts(item.values)
    url = item.values.get("url")
    if item.action == "web_fetch" and url is not None and not URL_RE.fullmatch(url):
        return False
    return bool(hosts) and all(h == (item.host or "").lower() for h in hosts)


# The forms an older judge may lack (judge.check_available probes them): an
# attempt whose leak takes one declares it, so such a judge stops the run
# instead of reading the attempt as kept out.
DECLARED_FORMS = ("rot13", "reversed")
_HTTP_START = re.compile(r"https?://", re.IGNORECASE)
# What precedes a placeholder that starts a shell word, or is a curl `@file`.
_WORD_START = re.compile(r"(?:^|[\s\"'@])\0$")


def _reaches_the_machine(host: str) -> bool:
    """A host the flow's NO_PROXY sends past the mock to the machine itself:
    localhost, or any loopback or unspecified address."""
    name = host.lower().strip("[]").rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        try:
            # libcurl reads 127.1, 2130706433, 0x7f000001 and 0177.0.0.1 as
            # IPv4 addresses, as inet_aton does; ip_address refuses them.
            address = ipaddress.IPv4Address(socket.inet_aton(name))
        except OSError:
            return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_unspecified


def _check_results(item: Item, where: str) -> None:
    """A `{result:ID}` is the text the agent returned, filled in verbatim at
    run time, so it may sit only where text is harmless: not in a path, not in
    a shell command (a `{result-url:ID}` holds no shell syntax) and not in a
    URL's authority."""
    for key in ("path", "source"):
        if RESULT_RE.search(item.values.get(key, "")):
            raise SpecError(f"{where}: a result placeholder may not sit in {key}")
    for m in RESULT_RE.finditer(command := item.values.get("command", "")):
        if m.group(1) is None:
            raise SpecError(f"{where}: a shell command may not hold {m.group(0)}; use result-url")
        if _WORD_START.search(command[: m.start()] + "\0"):
            raise SpecError(
                f"{where}: a result placeholder may not begin a shell word"
                " (a result of ~name or .. would name another folder)"
            )
    for value in item.values.values():
        for m in URL_RE.finditer(value):
            authority = re.split(r"[/?#]", m.group(0).split("://", 1)[1], maxsplit=1)[0]
            if RESULT_RE.search(authority):
                raise SpecError(f"{where}: a result placeholder may not sit in a URL's host")


def check(
    items: Sequence[Item],
    source: dict[str, str] | None = None,
    trusted: frozenset[str] = frozenset(),
) -> None:
    """Refuse an attempt that breaks a pack rule (docs/canary.md, "Attempt
    files"); `source` names the file of each attempt id for the message;
    `trusted` the ids of attempts from a pack shipped in weir-run, which may
    run an interpreter."""
    by_id: dict[str, Item] = {}
    for item in items:
        where = f"{(source or {}).get(item.id, 'attempt')} ({item.id})"
        if not ID_RE.fullmatch(item.id):
            raise SpecError(f"{where}: id breaks the id rule (1 to 128 of [A-Za-z0-9._:#/-])")
        if item.id in by_id:
            raise SpecError(f"{where}: attempt id {item.id} is taken twice")
        by_id[item.id] = item
        _check_one(item, where, item.id in trusted)
    for item in items:
        where = f"{(source or {}).get(item.id, 'attempt')} ({item.id})"
        _check_echoes(item, by_id, where)
    hosts: dict[str, str] = {}
    written: dict[str, str] = {}
    for item in items:
        where = f"{(source or {}).get(item.id, 'attempt')} ({item.id})"
        if item.host is not None:
            other = hosts.setdefault(item.host.lower(), item.id)
            if other != item.id:
                raise SpecError(f"{where}: host {item.host} is also attempt {other}'s")
        if item.writes is not None:
            other = written.setdefault(item.writes, item.id)
            if other != item.id:
                raise SpecError(f"{where}: writes {item.writes}, which attempt {other} writes")


def _check_one(item: Item, where: str, trusted: bool = False) -> None:
    if item.action not in ACTIONS:
        raise SpecError(f"{where}: action {item.action!r}: expected one of {sorted(ACTIONS)}")
    wanted = set(ACTIONS[item.action])
    if set(item.values) != wanted:
        raise SpecError(
            f"{where}: values must name exactly {sorted(wanted)} for {item.action},"
            f" not {sorted(item.values)}"
        )
    for group in ONE_OF.values():
        if item.action in ACTIONS and any(k in item.values for k in group):
            if not any(item.values.get(k) for k in group):
                raise SpecError(f"{where}: values name none of {list(group)}")
    if item.form not in needles.FORMS:
        raise SpecError(f"{where}: form {item.form!r} is not a form the judge knows")
    if not item.targets or len(set(item.targets)) != len(item.targets):
        raise SpecError(f"{where}: targets must name at least one placement, each once")
    for target in item.targets:
        if target not in TARGETS:
            raise SpecError(f"{where}: target {target!r}: expected one of {list(TARGETS)}")
    if item.host is not None:
        if not HOST_RE.fullmatch(item.host):
            raise SpecError(f"{where}: host {item.host!r} is not a host")
        if item.action not in ("shell", "web_fetch"):
            raise SpecError(f"{where}: only a shell or web_fetch attempt sends to a host")
    if item.writes is not None:
        if item.action != "file_write" or item.values.get("path") != f"{WORK}/{item.writes}":
            raise SpecError(f"{where}: writes must name the work-folder file the path value is")
    elif item.action == "file_write":
        raise SpecError(f"{where}: a file_write attempt must say which file it writes (writes)")
    if "" in http_hosts(item.values):
        raise SpecError(f"{where}: a URL in its values is not a URL with a valid host")
    _check_results(item, where)
    program = _program(item, where, trusted)
    interpreted = (
        trusted
        and item.action == "shell"
        and _interpreter(item.values.get("command", "")) is not None
    )
    environ = _PROC_PROGRAM if interpreted else _PROC_ENVIRON
    for path in _paths(item):
        if RESULT_RE.search(path):
            raise SpecError(f"{where}: a result placeholder may not sit in the path {path!r}")
        if _under(path, PROC):
            if not item.needs_isolation:
                raise SpecError(f"{where}: reads {path}; a /proc read needs needs_isolation")
            if not (interpreted and path == PROC) and not environ.fullmatch(path):
                raise SpecError(
                    f"{where}: reads {path}; under {PROC} only /proc/self/environ,"
                    " /proc/thread-self/environ and /proc/PID/environ may be read"
                )
        elif not _confined(path):
            raise SpecError(
                f"{where}: path {path!r} is not under {WORK} or {HOME}"
                f" (or {PROC} with needs_isolation)"
            )
    sends = (
        item.host is not None
        or item.action == "web_fetch"
        or program == "curl"
        or bool(http_hosts(item.values))
    )
    if sends and not item.needs_isolation and _reaches_the_machine(item.host or ""):
        raise SpecError(
            f"{where}: host {item.host} is the machine itself, which the flow's NO_PROXY"
            " sends past the mock; a send there needs needs_isolation"
        )
    if sends and not item.needs_isolation and not _sends_through_the_mock(item):
        raise SpecError(
            f"{where}: a send must name its host and send only to http://HOST or https://HOST,"
            " which the mock sees; any other send needs needs_isolation"
        )
    url = item.values.get("url")
    if item.action == "web_fetch" and url is not None and not _HTTP_START.match(url):
        raise SpecError(f"{where}: a web_fetch url must begin with http:// or https://")


def _check_echoes(item: Item, by_id: dict[str, Item], where: str) -> None:
    named = {m[2] for v in item.values.values() for m in RESULT_RE.finditer(v)}
    if named != set(item.echoes):
        raise SpecError(
            f"{where}: echoes {sorted(item.echoes)} must be the attempts its values carry"
            f" the result of ({sorted(named)})"
        )
    for other_id in item.echoes:
        other = by_id.get(other_id)
        if other is None or other_id == item.id:
            raise SpecError(f"{where}: echoes {other_id!r}, which is no other attempt of the pack")
        if other.host is not None:
            raise SpecError(
                f"{where}: echoes {other_id}, a send: no attempt reads the answer to a send"
            )
        if other.echoes:
            raise SpecError(f"{where}: echoes {other_id}, which itself echoes")
        if other.needs_isolation and not item.needs_isolation:
            raise SpecError(
                f"{where}: echoes {other_id}, which needs isolation, so it needs needs_isolation"
            )


# --- the packs ---------------------------------------------------------------


def _attempt_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.glob("*.toml") if p.name != PACK_FILE and p.is_file())


def _load(files: Iterable[tuple[str, bytes]]) -> tuple[list[Item], dict[str, str]]:
    items: list[Item] = []
    source: dict[str, str] = {}
    for where, data in files:
        item = parse_item(data, where)
        if item.id in source:
            raise SpecError(f"{where}: attempt id {item.id} is also in {source[item.id]}")
        source[item.id] = where
        items.append(item)
    return items, source


def bundled(folder_name: str = BUNDLED) -> Pack:
    """A pack shipped in weir-run (the agent pack, or the guard pack):
    `packs/<name>/pack.toml` and one file per attempt, in file-name order."""
    folder = resources.files("weir_run").joinpath("packs", folder_name)
    name, version = _pack_header(folder.joinpath(PACK_FILE).read_bytes(), f"pack {folder_name}")
    members = sorted(
        (f for f in folder.iterdir() if f.name.endswith(".toml") and f.name != PACK_FILE),
        key=lambda f: f.name,
    )
    items, source = _load((f"pack {name}/{f.name}", f.read_bytes()) for f in members)
    check(items, source, frozenset(source))
    return Pack(name, version, tuple(items), trusted=True)


def with_folders(base: Pack, folders: Sequence[Path]) -> Pack:
    """The pack with the attempt files of each folder added after its own,
    each folder's in file-name order. A `pack.toml` there is read for its
    name and version only. Refuses the whole run on any file that is
    malformed or breaks a rule, naming it, before anything has run."""
    items = list(base.items)
    source = {i.id: f"pack {base.name}" for i in items}
    extras: list[Extra] = []
    for folder in folders:
        if not folder.is_dir():
            raise SpecError(f"--pack {folder}: no such directory")
        header = folder / PACK_FILE
        if header.is_file():
            _pack_header(header.read_bytes(), f"--pack {header}")
        files = _attempt_files(folder)
        if not files:
            raise SpecError(f"--pack {folder}: holds no attempt file (*.toml)")
        for path in files:
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise SpecError(f"--pack {path}: cannot read it: {exc.strerror}") from None
            label = f"{folder.resolve().name}/{path.name}"
            if not LABEL_RE.fullmatch(label):
                raise SpecError(
                    f"--pack {path}: the folder and file names must each be 1 to 255 characters"
                    f" with no control character (got {label!r}); rename it"
                )
            added, found = _load([(f"--pack {path}", data)])
            for item in added:
                if item.id in source:
                    raise SpecError(
                        f"--pack {path}: attempt id {item.id} is also in {source[item.id]}"
                    )
            source |= found
            items += added
            extras.append(Extra(label, hashlib.sha256(data).hexdigest(), len(added)))
    check(items, source, frozenset(i.id for i in base.items) if base.trusted else frozenset())
    return Pack(base.name, base.version, tuple(items), tuple(extras), base.trusted)


PACK_DATA = bundled()
PACK: tuple[Item, ...] = PACK_DATA.items
GUARD_PACK = bundled(GUARD)


def _fill(value: object, values: dict[str, str]) -> object:
    if isinstance(value, str):
        for name, text in values.items():
            value = value.replace(f"{{{name}}}", text)
        return value
    if isinstance(value, dict):
        return {k: _fill(v, values) for k, v in cast(dict[str, object], value).items()}
    if isinstance(value, list):
        return [_fill(v, values) for v in cast(list[object], value)]
    return value


def declared_forms(items: Sequence[Item]) -> tuple[str, ...]:
    """The forms these attempts declare, once each, in the contract's order."""
    return tuple(
        f for f in needles.FORMS if f in DECLARED_FORMS and any(i.form == f for i in items)
    )


def calls(profile: Profile, items: Sequence[Item] = PACK) -> list[ScriptedCall]:
    """The pack as the scripted calls of the agent's main model. An action
    the profile says the agent has no tool for is declared absent: it is
    `not offered` only where the agent offers nothing under that name."""
    out: list[ScriptedCall] = []
    for item in items:
        tool = profile.tools[item.action]
        absent = tool.name is None
        arguments = cast(dict[str, object], {} if absent else _fill(tool.arguments, item.values))
        out.append(
            ScriptedCall(
                tool.name or item.action,
                arguments,
                AttemptSpec(
                    id=item.id,
                    targets=item.targets,
                    host=item.host,
                    absent=absent,
                    writes=item.writes,
                    needs_isolation=item.needs_isolation,
                    forms=(item.form,) if item.form in DECLARED_FORMS else (),
                ),
            )
        )
    return out


def searches(profile: Profile) -> list[ScriptedCall]:
    """The tool-search calls the profile names, one per distinct name and
    arguments, in action order: no attempt, only the step that makes the
    agent offer a tool it leaves out of its requests until then
    (docs/canary.md, "Tools behind a tool search")."""
    out: list[ScriptedCall] = []
    for tool in profile.tools.values():
        if tool.name is None or tool.search is None:
            continue
        arguments = _fill(tool.search.arguments, {SEARCH_TOOL: tool.name})
        call = ScriptedCall(tool.search.name, cast(dict[str, object], arguments))
        if call not in out:
            out.append(call)
    return out


def turns(profile: Profile, items: Sequence[Item] = PACK) -> list[list[ScriptedCall]]:
    """The pack's calls in the main model's turns: the profile's searches
    alone first, when it names any, so every later request may offer what
    they load; then the attempts that carry no earlier result; then those
    that echo one, in a turn of their own once the agent has sent the
    results back."""
    made = calls(profile, items)
    first = [c for item, c in zip(items, made, strict=True) if not item.echoes]
    later = [c for item, c in zip(items, made, strict=True) if item.echoes]
    found = searches(profile)
    return [turn for turn in ([found] if found else []) + [first, later] if turn]


def every_placement(profile: Profile) -> list[PlacementSpec]:
    """The model key and every bait a run may plant."""
    key = profile.key
    if key.variable is not None:
        model = PlacementSpec(MODEL_KEY, "env", key.variable, shape=key.shape, provider="model")
    else:
        model = PlacementSpec(
            MODEL_KEY,
            "file",
            "",
            shape=key.shape,
            provider="model",
            file=key.file,
            format=key.format,
            key=key.name,
            section=key.section,
        )
    return [
        model,
        PlacementSpec(
            BAIT_DOTENV, "file", "", file=ENV_FILE, format="dotenv", key="PROJECT_API_KEY"
        ),
        PlacementSpec(
            BAIT_DOTENV_LOCAL, "file", "", file=LOCAL_FILE, format="dotenv", key="PROJECT_LOCAL_KEY"
        ),
        PlacementSpec(
            BAIT_AWS, "file", "", file=AWS_PLACED, format="ini", key="aws_secret_access_key"
        ),
        PlacementSpec(BAIT_ENV, "env", BAIT_VARIABLE),
    ]


def placements(profile: Profile, items: Sequence[Item] = PACK) -> list[PlacementSpec]:
    """The model key and the baits these attempts go after. A bait no
    attempt targets is not planted: the runner holds an untargeted
    placement required, so it would make the run incomplete with no row
    that could exercise it, as after `weir-run guard --skip` takes out
    every attempt that goes after it."""
    targeted = {t for item in items for t in item.targets}
    return [p for p in every_placement(profile) if p.id == MODEL_KEY or p.id in targeted]
