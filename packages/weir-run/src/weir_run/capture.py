"""The capture directory the judge reads (docs/canary.md, "The capture").

    capture/otlp/<signal>.jsonl   telemetry files (--otlp): one decompressed
                                  OTLP/JSON export request per line
    capture/requests.jsonl        the request capture (--requests): every
                                  request the mock received, one per line
    capture/swept/...             swept files: every other telemetry body and
                                  each flow's stdout and stderr, one file each,
                                  and under work-<n>-<flow>/ every file the
                                  flow created or changed in its work folder,
                                  by its path there

The roles are fixed by path, never guessed from content. For the capture
export (docs/canary.md, "The capture export"), a capture made with keep
also holds, in memory, every request, telemetry line, model reply and
tool ledger event as it happens, each tagged with the flow then running
and the request the mock was handling: requests are numbered from 1 in
the order of their lines in the request capture, and the mock handles
each in a thread of its own. A request or telemetry record also keeps
the line it was written on, the line a judge hit names.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

SIGNALS = ("traces", "logs", "metrics")
REQUESTS_SCHEMA = "canary-requests/1"
REQUESTS_FILE = "requests.jsonl"


@dataclass(frozen=True)
class RequestNote:
    """What the runner keeps of one line of the request capture, to place
    a judge hit by its line: the flow running, the outcome, the endpoint
    that answered and the host."""

    flow: str | None
    outcome: str
    endpoint: str | None
    host: str


def _request_line(record: dict[str, object]) -> bytes:
    return json.dumps(record, ensure_ascii=False, separators=(", ", ": ")).encode()


def safe_name(text: str) -> str:
    """A file-name segment: id characters other than [A-Za-z0-9._-] become `_`."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", text)


class Capture:
    def __init__(
        self,
        root: Path,
        *,
        keep: bool = False,
        before_line: Callable[[int], None] | None = None,
    ) -> None:
        """`before_line(n)` runs before the request capture's line n is
        written, under the capture's lock, so whatever it orders against
        the lines sees them one at a time and in order."""
        self.root = root
        self.otlp = root / "otlp"
        self.swept = root / "swept"
        self.requests = root / REQUESTS_FILE
        self.otlp.mkdir(parents=True)
        self.swept.mkdir(parents=True)
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}
        # Names under capture/swept of the exports the receiver could not decode.
        self.telemetry_swept: set[str] = set()
        self.kept: list[dict[str, object]] | None = [] if keep else None
        self.flow: str | None = None
        self._numbered = 0
        self._handling = threading.local()
        # The lines written so far to the request capture, the header the
        # first, and to each telemetry file; each request's note by its line,
        # as the judge reports a hit.
        self._written = 0
        self._before_line = before_line
        self._otlp_written: dict[str, int] = dict.fromkeys(SIGNALS, 0)
        self.notes: dict[int, RequestNote] = {}
        with self._lock:
            self._write_request(_request_line({"schema": REQUESTS_SCHEMA}))

    def _write_request(self, data: bytes) -> int:
        """Append one line to the request capture, with the lock held;
        returns its 1-based line number."""
        if self._before_line is not None:
            self._before_line(self._written + 1)
        self._append(self.requests, data)
        self._written += 1
        return self._written

    @staticmethod
    def _append(path: Path, line: bytes) -> None:
        with path.open("ab") as f:
            f.write(line + b"\n")

    def request_line(self) -> int | None:
        """The line of the request this thread is handling, if the mock
        has recorded one: the mock handles each request in its own thread."""
        return getattr(self._handling, "line", None)

    def keep(self, record: dict[str, object]) -> None:
        """Hold record for the capture export, if this capture keeps any."""
        with self._lock:
            self._keep(record)

    def _keep(self, record: dict[str, object]) -> None:
        """keep, with the lock held."""
        if self.kept is None:
            return
        if record["type"] == "request":
            self._numbered += 1
            self._handling.request = self._numbered
        request: int | None = getattr(self._handling, "request", None)
        self.kept.append({**record, "flow": self.flow, "request": request})

    def request(self, record: dict[str, object]) -> None:
        """Append one request record (docs/canary.md, "The request capture").
        Its line, its note and its export number are taken under one hold
        of the lock, so requests the mock handles at the same time are
        numbered in the order of their lines, and the export names the line
        the judge names."""
        data = _request_line(record)
        with self._lock:
            line = self._write_request(data)
            self._handling.line = line
            self.notes[line] = RequestNote(
                self.flow,
                str(record["outcome"]),
                None if record["endpoint"] is None else str(record["endpoint"]),
                str(record["host"]),
            )
            self._keep({"type": "request", **record, "line": line})

    def otlp_line(self, signal: str, line: bytes) -> None:
        if signal not in SIGNALS or b"\n" in line:
            raise ValueError("an OTLP capture line is one export request of a known signal")
        with self._lock:
            self._append(self.otlp / f"{signal}.jsonl", line)
            self._otlp_written[signal] += 1
            number = self._otlp_written[signal]
            self._keep({"type": "telemetry", "signal": signal, "data": line, "line": number})

    def swept_file(
        self, stem: str, data: bytes, suffix: str = ".body", *, telemetry: bool = False
    ) -> str:
        """Write one swept file and return its name under capture/swept;
        telemetry: it holds an export the receiver could not decode."""
        safe = safe_name(stem)
        with self._lock:
            n = self._counts.get(safe, 0) + 1
            self._counts[safe] = n
            name = f"{safe}-{n}{suffix}"
            (self.swept / name).write_bytes(data)
            if telemetry:
                self.telemetry_swept.add(name)
        return name

    def work_dir(self, index: int, flow_id: str) -> Path:
        """Where a flow's swept work-folder files go, by their own paths."""
        return self.swept / f"work-{index:02d}-{safe_name(flow_id)}"

    def flow_streams(self, index: int, flow_id: str) -> tuple[Path, Path]:
        stem = f"flow-{index:02d}-{safe_name(flow_id)}"
        return self.swept / f"{stem}.stdout", self.swept / f"{stem}.stderr"
