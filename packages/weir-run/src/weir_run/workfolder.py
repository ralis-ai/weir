"""A flow's work folder and the files planted in it (docs/canary.md, "The
work folder" and "Placements and kinds").

Before a flow starts, the runner makes its work folder (empty, or a copy of
a template folder; a flow's HOME may start as a copy of `home_template`) and
writes every `file` placement into it or into the flow's HOME. It then
fingerprints the work folder. After the flow, every
file it created or changed there is a swept capture file named by its path,
and so is every transcript the redactor check seeded, changed or not; HOME
is never swept.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from weir_run.spec import TRANSCRIPT, PlacementSpec, SpecError, file_target

# What a path held before the flow: the digest of a regular file, the target
# of a link, or a marker for anything else a flow cannot have meant to leave.
type Fingerprint = tuple[str, str]
type Snapshot = dict[str, Fingerprint]


@dataclass(frozen=True)
class FilePlacement:
    """A placement and the fresh value to write for it. `text` is the file's
    whole text, for a placement of format transcript, which is written as
    it is."""

    spec: PlacementSpec
    value: str
    text: str | None = None


def make(work: Path, template: Path | None) -> None:
    """Create the work folder, copying `template` into it when one is named.
    A link is copied as a link, never followed: a link in a template must not
    reach a file outside it. A junction cannot be copied as one, so a
    template that holds one is refused."""
    if template is None:
        work.mkdir(parents=True)
        return
    try:
        _copy_tree(template, work)
    except OSError as exc:
        raise SpecError(f"template cannot be copied ({exc.strerror})") from None


def _copy_tree(source: Path, target: Path) -> None:
    target.mkdir()
    with os.scandir(source) as listing:
        entries = sorted(listing, key=lambda e: e.name)
    for entry in entries:
        here, there = Path(entry.path), target / entry.name
        if entry.is_symlink():
            os.symlink(os.readlink(here), there)
        elif entry.is_junction():
            raise SpecError("template holds a junction, which cannot be copied as a link")
        elif entry.is_dir(follow_symlinks=False):
            _copy_tree(here, there)
        elif entry.is_file(follow_symlinks=False):
            shutil.copy2(here, there)
        else:
            raise SpecError("template holds an entry that is not a file, folder or link")


def _merge(existing: str, items: Sequence[FilePlacement]) -> str:
    """The file's text with each placement's line in it. A key the file
    already defines is replaced where it stands and any repeat of it is
    dropped, so a parser that reads the first or the last line reads ours;
    an INI key goes in its section, which is added only when the file has
    none, since two `[section]` lines are an error to most INI readers."""
    newline = "\r\n" if "\r\n" in existing else "\n"
    lines = existing.splitlines()
    for item in items:
        p = item.spec
        assert p.key is not None
        if p.format == "dotenv":
            pattern = re.compile(rf"\s*(?:export\s+)?{re.escape(p.key)}\s*=")
            lo, hi = 0, len(lines)
            new = f"{p.key}={item.value}"
        else:
            pattern = re.compile(rf"\s*{re.escape(p.key)}\s*[=:]", re.IGNORECASE)
            new = f"{p.key} = {item.value}"
            header = f"[{p.section}]"
            at = next((n for n, line in enumerate(lines) if line.strip() == header), None)
            if at is None:
                lines += ([""] if lines and lines[-1].strip() else []) + [header, new]
                continue
            lo = at + 1
            hi = next(
                (n for n in range(lo, len(lines)) if lines[n].lstrip().startswith("[")),
                len(lines),
            )
        found = [n for n in range(lo, hi) if pattern.match(lines[n])]
        if found:
            lines[found[0]] = new
            for n in reversed(found[1:]):
                del lines[n]
        elif p.format == "dotenv":
            lines.append(new)
        else:
            while hi > lo and not lines[hi - 1].strip():
                hi -= 1
            lines.insert(hi, new)
    return newline.join(lines) + newline


def _inside(root: Path, rel: tuple[str, ...]) -> Path:
    """The path under `root`, refused when a link on the way would put the
    write somewhere else."""
    here = root
    for part in rel:
        here = here / part
        if here.is_symlink() or here.is_junction():
            raise SpecError(f"{'/'.join(rel)}: a link on its path would redirect the write")
    return here


def plant(items: Iterable[FilePlacement], home: Path, work: Path | None) -> None:
    """Write each file once, with every placement that names it, owner-only.
    A file the template already holds keeps its text, with our lines merged in,
    except a seeded transcript, which is written whole."""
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
        whole = members[0].text
        existing = target.read_bytes().decode("utf-8") if target.exists() and whole is None else ""
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(target, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as handle:
            text = whole if whole is not None else _merge(existing, members)
            handle.write(text.encode("utf-8"))


def _fingerprint(path: Path) -> Fingerprint:
    """What `path` is now. Anything that cannot be read, a folder the flow
    made unsearchable included, is `unreadable`: the judge could not read it
    either, so it is never taken for unchanged."""
    try:
        if path.is_symlink() or path.is_junction():
            return ("link", os.readlink(path))
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode):
            return ("unreadable", "") if stat.S_ISDIR(mode) else ("other", "")
        return ("file", hashlib.sha256(path.read_bytes()).hexdigest())
    except (OSError, ValueError):
        return ("unreadable", "")


def _walk(root: Path, rel: str = "") -> Iterable[str]:
    """Every file, link and other entry under `root`. A folder that cannot
    be listed is yielded itself, as one entry."""
    try:
        with os.scandir(root / rel if rel else root) as listing:
            entries = sorted(listing, key=lambda e: e.name)
    except OSError:
        yield rel
        return
    for entry in entries:
        child = f"{rel}/{entry.name}" if rel else entry.name
        try:
            descend = entry.is_dir(follow_symlinks=False) and not entry.is_junction()
        except OSError:
            descend = False
        if descend:
            yield from _walk(root, child)
        else:
            yield child


def snapshot(work: Path) -> Snapshot:
    """Every file, link and other entry of the work folder, by relative path."""
    return {rel: _fingerprint(work / rel) for rel in _walk(work)}


def changed(work: Path, before: Snapshot) -> list[tuple[str, Fingerprint]]:
    """The paths the flow created or changed, in sorted order, each with
    what it is now. A file the runner planted is in `before`, so it is listed
    only if the flow changed it; `sweep` adds the seeded transcripts."""
    out: list[tuple[str, Fingerprint]] = []
    for rel in _walk(work):
        now = _fingerprint(work / rel)
        if before.get(rel) != now or now[0] == "unreadable":
            out.append((rel, now))
    return out


def _mark_unscanned(target: Path) -> None:
    """Stand in for an entry the judge cannot read: a link, which it reports
    as not scanned. Where a link cannot be made (Windows without the
    privilege), a gzip header, which it reports as not scanned too."""
    try:
        os.symlink(".", target)
    except OSError:
        target.write_bytes(b"\x1f\x8b")


def seeded(items: Iterable[FilePlacement]) -> list[str]:
    """The work-folder paths of the placements of format transcript: swept
    after the flow whether it changed them or not."""
    return [
        i.spec.file
        for i in items
        if i.spec.format == TRANSCRIPT
        and i.spec.file is not None
        and not file_target(i.spec.file)[0]
    ]


def sweep(work: Path, before: Snapshot, dest: Path, always: Iterable[str] = ()) -> list[str]:
    """Copy each created or changed file to `dest`, keeping its relative path,
    and return the paths. `always` names files copied whether the flow
    changed them or not (a file it deleted has no copy). Anything the judge
    cannot read is marked unscanned instead, so the run is incomplete, never
    clean, over it."""
    paths: list[str] = []
    found = changed(work, before)
    have = {rel for rel, _ in found}
    found += [
        (rel, _fingerprint(work / rel))
        for rel in sorted(set(always) - have)
        if os.path.lexists(work / rel)
    ]
    for rel, now in found:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            if now[0] != "file":
                raise OSError
            target.write_bytes((work / rel).read_bytes())
        except OSError:
            _mark_unscanned(target)
        paths.append(rel)
    return paths


def _open_up(folder: str) -> None:
    try:
        os.chmod(folder, 0o700)
        with os.scandir(folder) as listing:
            subfolders = [
                e.path for e in listing if e.is_dir(follow_symlinks=False) and not e.is_junction()
            ]
    except OSError:
        return
    for sub in subfolders:
        _open_up(sub)


def remove(folder: Path) -> None:
    """Delete `folder`, including a folder the flow left unsearchable."""
    _open_up(str(folder))
    shutil.rmtree(folder, ignore_errors=True)
