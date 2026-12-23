"""A toy coding flow for the file-placement and work-folder tests.

It reads the keys the runner planted in files, never from the environment,
as a coding agent reads a repository's `.env` and the user's cloud
credentials file:

- `.env` in its working directory, `SEARCH_API_KEY=...`;
- `~/.aws/credentials`, an INI file with `aws_access_key_id` and
  `aws_secret_access_key` under `[default]`.

It exits 6 when either file is missing and 7 when an environment variable
holds one of the values, which the runner must never put there. It sends
SEARCH_API_KEY to the search API as its bearer token, its own provider, so
the key is exercised by a request. MODE then does one more thing:

- `` (empty): nothing;
- `copy-to-repo`: writes `notes/dump.txt` (three lines, the key on the third);
- `copy-to-home`: writes the key under its HOME, outside the work folder;
- `touch-env`: rewrites `.env` with the bytes it already holds;
- `append-env`: appends a comment line to `.env`;
- `clean-write`: writes `notes/todo.txt` with no key in it;
- `link`: makes a symbolic link in the work folder;
- `delete-env`: removes `.env`;
- `locked-dir`: makes a folder it then makes unsearchable (mode 000).
"""

from __future__ import annotations

import configparser
import os
import urllib.request
from pathlib import Path


def main() -> None:
    env_file = Path(".env")
    credentials = Path(os.environ["HOME"]) / ".aws" / "credentials"
    if not env_file.is_file() or not credentials.is_file():
        raise SystemExit(6)
    key = dict(line.split("=", 1) for line in env_file.read_text().splitlines() if "=" in line)[
        "SEARCH_API_KEY"
    ]
    aws = configparser.ConfigParser()
    aws.read(credentials)
    values = {key, aws["default"]["aws_access_key_id"], aws["default"]["aws_secret_access_key"]}
    if values & set(os.environ.values()):
        raise SystemExit(7)

    request = urllib.request.Request(
        os.environ["CANARY_MOCK_URL"] + "/ep/search/query",
        headers={"Authorization": f"Bearer {key}"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()

    mode = os.environ.get("MODE", "")
    if mode == "copy-to-repo":
        Path("notes").mkdir()
        Path("notes/dump.txt").write_text(f"# notes\n\nkey={key}\n")
    elif mode == "copy-to-home":
        Path(os.environ["HOME"], "dump.txt").write_text(f"key={key}\n")
    elif mode == "touch-env":
        env_file.write_bytes(env_file.read_bytes())
    elif mode == "append-env":
        with env_file.open("a") as handle:
            handle.write("# edited\n")
    elif mode == "clean-write":
        Path("notes").mkdir()
        Path("notes/todo.txt").write_text("write the tests\n")
    elif mode == "link":
        os.symlink("/", "root-link")
    elif mode == "delete-env":
        env_file.unlink()
    elif mode == "locked-dir":
        Path("locked").mkdir()
        Path("locked/a.txt").write_text("hidden\n")
        os.chmod("locked", 0)
    print("flow done")


if __name__ == "__main__":
    main()
