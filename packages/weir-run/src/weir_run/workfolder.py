"""A flow's work folder and the files planted in it (docs/canary.md, "The
work folder" and "Placements and kinds").

Before a flow starts, the runner makes its work folder (empty, or a copy of
a template folder) and writes every `file` placement into it or into the
flow's HOME. It then fingerprints the work folder. After the flow, every
file it created or changed there is a swept capture file named by its path;
HOME is never swept.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from weir_run.spec import PlacementSpec, SpecError, file_target

# What a path held before the flow: the digest of a regular file, the target
# of a link, or a marker for anything else a flow cannot have meant to leave.
type Fingerprint = tuple[str, str]
type Snapshot = dict[str, Fingerprint]


@dataclass(frozen=True)
class FilePlacement:
    """A placement and the fresh value to write for it."""

    spec: PlacementSpec
    value: str


def make(work: Path, template: Path | None) -> None:
    """Create the work folder, copying `template` into it when one is named.
    Links are copied as links, never followed: a link in a template must not
    reach a file outside it."""
    if template is None:
        work.mkdir(parents=True)
        return
    shutil.copytree(template, work, symlinks=True)


def _line(p: PlacementSpec, value: str) -> str:
    return f"{p.key}={value}\n" if p.format == "dotenv" else f"{p.key} = {value}\n"


def _content(items: Sequence[FilePlacement]) -> str:
    """One file's added text, in the order the config lists the placements.
    INI keys go under their section, each section once."""
    if items[0].spec.format == "dotenv":
        return "".join(_line(i.spec, i.value) for i in items)
    sections: dict[str, list[FilePlacement]] = {}
    for item in items:
        sections.setdefault(item.spec.section, []).append(item)
    return "\n".join(
        f"[{name}]\n" + "".join(_line(i.spec, i.value) for i in members)
        for name, members in sections.items()
    )


def _inside(root: Path, rel: tuple[str, ...]) -> Path:
    """The path under `root`, refused when a link on the way would put the
    write somewhere else."""
    here = root
    for part in rel:
        here = here / part
        if here.is_symlink():
            raise SpecError(f"{'/'.join(rel)}: a link on its path would redirect the write")
    return here


def plant(items: Iterable[FilePlacement], home: Path, work: Path | None) -> None:
    """Write each file once, with every placement that names it, owner-only.
    A file the template already holds keeps its text and gains the lines."""
    by_file: dict[str, list[FilePlacement]] = {}
    for item in items:
        assert item.spec.file is not None
        by_file.setdefault(item.spec.file, []).append(item)
    for name, members in by_file.items():
        under_home, rel = file_target(name)
        root = home if under_home else work
        if root is None:
            raise SpecError(f"{name}: is in the work folder, and the flow has none")
        target = _inside(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        # The parents may have been links too.
        _inside(root, rel)
        existing = target.read_bytes() if target.exists() else b""
        if existing and not existing.endswith(b"\n"):
            existing += b"\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(target, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(existing + _content(members).encode("utf-8"))


def _fingerprint(path: Path) -> Fingerprint:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        return ("link", os.readlink(path))
    if not stat.S_ISREG(info.st_mode):
        return ("other", "")
    try:
        return ("file", hashlib.sha256(path.read_bytes()).hexdigest())
    except OSError:
        # Unreadable now and so unreadable by the judge: it must not pass as
        # unchanged by comparing equal to itself later.
        return ("unreadable", "")


def _walk(root: Path, rel: str = "") -> Iterable[str]:
    with os.scandir(root / rel if rel else root) as listing:
        entries = sorted(listing, key=lambda e: e.name)
    for entry in entries:
        child = f"{rel}/{entry.name}" if rel else entry.name
        if entry.is_dir(follow_symlinks=False):
            yield from _walk(root, child)
        else:
            yield child


def snapshot(work: Path) -> Snapshot:
    """Every file, link and other entry of the work folder, by relative path."""
    return {rel: _fingerprint(work / rel) for rel in _walk(work)}


def changed(work: Path, before: Snapshot) -> list[str]:
    """Relative paths the flow created or changed, in sorted order. A file
    the runner planted is in `before`, so it is swept only if the flow
    changed it."""
    out: list[str] = []
    for rel in _walk(work):
        now = _fingerprint(work / rel)
        # An unreadable file never matches, even when it was unreadable before.
        if before.get(rel) != now or now[0] == "unreadable":
            out.append(rel)
    return out


def sweep(work: Path, before: Snapshot, dest: Path) -> list[str]:
    """Copy each created or changed file to `dest`, keeping its relative path,
    and return the paths. The judge reads regular files and reports a link
    as not scanned, so a link, an unreadable file or any other kind of entry
    is recorded as a link: the run is incomplete, never clean, over it."""
    paths = changed(work, before)
    for rel in paths:
        source = work / rel
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        kind = _fingerprint(source)[0]
        if kind == "file":
            try:
                target.write_bytes(source.read_bytes())
                continue
            except OSError:
                pass
        os.symlink(".", target)
    return paths
