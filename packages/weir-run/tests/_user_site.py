"""A user-site install, as `pip install --user` makes one: the interpreter
this test run's virtual environment was made from, which reaches that
environment's packages, weir_run and weir among them, only through a user
site in a scratch home."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
from collections.abc import Mapping
from pathlib import Path

import pytest

# APPDATA holds the user site on Windows, HOME elsewhere, and USERPROFILE
# is the home folder on Windows.
HOME_VARIABLES = ("HOME", "USERPROFILE", "APPDATA")

# The console script pip 26 writes for weir-scan's `weir`, given the
# interpreter it was installed for.
PIP_SCRIPT = """#!{python}
import sys
from weir.cli.main import main
if __name__ == '__main__':
    sys.argv[0] = sys.argv[0].removesuffix('.exe')
    sys.exit(main())
"""


def user_site(tmp_path: Path) -> tuple[str, dict[str, str]]:
    """The base interpreter, and an environment under which it imports
    weir_run and weir from a user site in tmp_path/home and finds them
    nowhere else."""
    assert sys.prefix != sys.base_prefix, "this test runs the base interpreter of a venv"
    # The interpreter a venv was made from has no public name; typeshed
    # leaves this attribute out.
    base = str(vars(sys)["_base_executable"])
    home = tmp_path / "home"
    home.mkdir()
    kept = ("PATH", "SYSTEMROOT", "PATHEXT", "TEMP", "TMP", "TMPDIR")
    env = {k: os.environ[k] for k in kept if k in os.environ} | {"PYTHONUTF8": "1"}
    env |= dict.fromkeys(HOME_VARIABLES, str(home))

    def python(code: str, under: Mapping[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [base, "-c", code], env=under, cwd=tmp_path, capture_output=True, encoding="utf-8"
        )

    site = Path(python("import site; print(site.getusersitepackages())", env).stdout.strip())
    site.mkdir(parents=True)
    # A path file runs its import lines; addsitedir also reads the
    # environment's own path files, which name this checkout's sources.
    purelib = sysconfig.get_paths()["purelib"]
    (site / "weir-run-test.pth").write_text(f"import site; site.addsitedir({purelib!r})\n")
    assert python("import weir_run, weir", env).returncode == 0
    # Under another home, such as a flow's own, the user site is gone.
    elsewhere = env | dict.fromkeys(HOME_VARIABLES, str(tmp_path))
    assert python("import weir_run", elsewhere).returncode != 0
    assert python("import weir", elsewhere).returncode != 0
    return base, env


def runner_home(monkeypatch: pytest.MonkeyPatch, home: str) -> None:
    """Give this test process, and so the runner it calls and the runner's
    judge, the home `home` and none of the user-site variables of the shell
    that runs the tests."""
    for name in HOME_VARIABLES:
        monkeypatch.setenv(name, home)
    monkeypatch.delenv("PYTHONUSERBASE", raising=False)
    monkeypatch.delenv("PYTHONNOUSERSITE", raising=False)


def user_scripts(env: Mapping[str, str]) -> Path:
    """Where `pip install --user` writes console scripts under env, which
    sets no PYTHONUSERBASE: the user scheme's scripts folder (Python's
    sysconfig documentation, "User scheme")."""
    major, minor = sys.version_info[:2]
    if sys.platform == "win32":
        return Path(env["APPDATA"], "Python", f"Python{major}{minor}", "Scripts")
    if vars(sys).get("_framework"):
        return Path(env["HOME"], "Library", "Python", f"{major}.{minor}", "bin")
    return Path(env["HOME"], ".local", "bin")


def this_venv_weir() -> Path:
    """This test run's own `weir`, in its virtual environment."""
    found = shutil.which("weir", path=str(Path(sys.executable).parent))
    assert found is not None
    return Path(found)


def install_weir(base: str, env: Mapping[str, str]) -> Path:
    """A `weir` in the user scripts folder under env, as
    `pip install --user weir-scan` leaves one for base: pip's console
    script, which imports weir only through the user site. On Windows pip
    writes an .exe launcher instead, which no test can write; a copy of this
    venv's own launcher stands in for it there, and runs this venv's
    Python."""
    scripts = user_scripts(env)
    scripts.mkdir(parents=True)
    if sys.platform == "win32":
        return Path(shutil.copy(this_venv_weir(), scripts))
    weir = scripts / "weir"
    weir.write_text(PIP_SCRIPT.format(python=base), encoding="utf-8")
    weir.chmod(0o755)
    return weir


def without_weir(path: str) -> str:
    """PATH without the folders that hold a `weir`."""
    folders = path.split(os.pathsep)
    return os.pathsep.join(f for f in folders if f and shutil.which("weir", path=f) is None)
