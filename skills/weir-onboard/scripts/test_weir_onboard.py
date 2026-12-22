"""Tests for weir-onboard's helpers and its drafts for weir-run's demo.

The demo tests read weir-run's demo from the Weir repository these skills
sit in, or from a read-only Weir clone named by WEIR_REPO, and copy it to a
temp directory; nothing is written into the repository. The weir-run tests
also need `weir-run` (WEIR_RUN, or on PATH) and its judge `weir`; without
them they are skipped, never faked. Every
credential-shaped value here is an obvious fixture built at run time.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "testdata" / "demo"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "onboard-check" / "scripts"))
import onboard_check  # noqa: E402
import weir_onboard  # noqa: E402

try:  # weir-run itself, when it is importable: in the Weir repository, under `uv run`
    from weir_run import spec as weir_spec
except ImportError:
    weir_spec = None

WEIR_REPO = Path(os.environ.get("WEIR_REPO") or HERE.parents[2])
DEMO = WEIR_REPO / "packages" / "weir-run" / "demo"
WEIR_RUN = os.environ.get("WEIR_RUN") or shutil.which("weir-run")
REF = "5728a4ba468895ed469df12923ff25038d3e736f # v0.10.1"
FAKE = "sk-proj-" + "FAKE" + "x7Qm2" * 8  # a generated fake by weir's rule


def call(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = weir_onboard.main(list(map(str, argv)))
    return code, out.getvalue(), err.getvalue()


def report(states=None, flows=None, result="clean", unmediated=()):
    states = states or {"env.OPENAI_API_KEY": "exercised"}
    placements = [{"id": i, "kind": i.split(".")[0], "required": not i.endswith("?"),
                   "state": s, "evidence": [], "hits": 0} for i, s in states.items()]
    for p in placements:
        p["id"] = p["id"].rstrip("?")
    return {"schema": "canary-report/2", "result": result, "exit_code": 0, "findings": [],
            "unmediated": [{"tool": t, "reason": "not_issued", "issued_tool": None, "count": 1}
                           for t in unmediated],
            "judge": {"schema": "canary-report/1", "result": result, "placements": placements,
                      "flows": [{"id": f, "status": s} for f, s in
                                (flows or {"demo": "ok"}).items()],
                      "incomplete": []}}


class TempCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="weir-onboard-test-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def write(self, name, text):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def fake_weir(self, doc):
        """A stand-in for the weir executable that prints a fixed report."""
        if sys.platform == "win32":  # it runs through a shebang line; the skills are Linux-only
            self.skipTest("a shebang script is not executable on Windows")
        path = self.write("bin/weir", f"#!{sys.executable}\nimport sys\n"
                                      f"sys.stdout.write({json.dumps(json.dumps(doc))})\n")
        path.chmod(0o755)
        return path


class Names(TempCase):
    TEMPLATE = (f"OPENAI_API_KEY={FAKE}\nexport SEARCH_API_KEY=your-search-key\n"
                "LOG_LEVEL=info\n# COMMENTED_KEY=x\nBANK_TOKEN=\n")

    def test_template_names_only(self):
        code, out, _ = call("names", "--env-file", self.write(".env.example", self.TEMPLATE),
                            "--weir", self.fake_weir({"schema": "weir-inventory/1",
                                                      "credentials": [], "env_unknown": []}))
        self.assertEqual(code, 0)
        names = {n["name"]: n for n in json.loads(out)["names"]}
        self.assertEqual(set(names),
                         {"OPENAI_API_KEY", "SEARCH_API_KEY", "LOG_LEVEL", "BANK_TOKEN"})
        self.assertNotIn(FAKE, out)
        self.assertNotIn("your-search-key", out)
        self.assertEqual(names["BANK_TOKEN"]["inventory"], "not listed")

    def test_a_real_env_is_refused_unread(self):
        for name in (".env", ".env.local", "secrets.env"):
            code, out, err = call("names", "--env-file", self.write(name, f"KEY={FAKE}\n"))
            self.assertEqual(code, 2, name)
            self.assertIn("not a template", err)
            self.assertNotIn(FAKE, out + err)

    def test_inventory_names_merge_and_withhold(self):
        inv = {"schema": "weir-inventory/1", "credentials": [
            {"name": "OPENAI_API_KEY", "source": "environment"},
            {"name": "aws_secret_access_key", "source": "standard_location"},
            {"name": "Ab3" * 8, "source": "environment"}],
            "env_unknown": [{"name": "SEARCH_BASE_URL", "location": "env"}]}
        self.assertEqual(weir_onboard.inventory_names(inv),
                         (["OPENAI_API_KEY"], ["SEARCH_BASE_URL"]))
        code, out, _ = call("names", "--env-file", self.write(".env.example", self.TEMPLATE),
                            "--weir", self.fake_weir(inv))
        self.assertEqual(code, 0)
        names = {n["name"]: n for n in json.loads(out)["names"]}
        self.assertEqual(names["OPENAI_API_KEY"]["inventory"], "credential")
        self.assertEqual(names["OPENAI_API_KEY"]["from"], ["template", "inventory"])
        self.assertEqual(names["SEARCH_BASE_URL"]["inventory"], "unknown")
        self.assertNotIn("aws_secret_access_key", names)  # a home file, never asked for
        self.assertNotIn("Ab3" * 8, out)

    def test_a_relative_weir_path_runs_from_the_callers_directory(self):
        inv = {"schema": "weir-inventory/1", "env_unknown": [],
               "credentials": [{"name": "OPENAI_API_KEY", "source": "environment"}]}
        self.fake_weir(inv)
        env_file = self.write(".env.example", self.TEMPLATE)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.dir)
        code, out, err = call("names", "--env-file", env_file, "--weir", "bin/weir")
        self.assertEqual(code, 0, err)
        names = {n["name"]: n["inventory"] for n in json.loads(out)["names"]}
        self.assertEqual(names["OPENAI_API_KEY"], "credential")
        self.assertEqual(call("names", "--env-file", env_file, "--weir", "bin/nope")[0], 2)

    def test_not_an_inventory_report(self):
        for doc in ({}, None, [], {"schema": "weir-inventory/2"}):
            with self.assertRaises(weir_onboard.InputError):
                weir_onboard.inventory_names(doc)
        code, _, err = call("names", "--env-file", self.write(".env.example", "A=1\n"),
                            "--weir", self.fake_weir({}))
        self.assertEqual((code, "weir-inventory/1" in err), (2, True))

    @unittest.skipUnless(shutil.which("weir"), "weir (weir-scan) is not installed")
    def test_weir_inventory_over_an_empty_home(self):
        code, out, _ = call("names", "--env-file", self.write(".env.example", self.TEMPLATE))
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertTrue(doc["inventory"])
        verdicts = {n["name"]: n["inventory"] for n in doc["names"]}
        self.assertEqual(verdicts["SEARCH_API_KEY"], "credential")
        self.assertNotIn(FAKE, out)


class Coverage(TempCase):
    def run_report(self, doc):
        return call("coverage", "--report", self.write("r.json", json.dumps(doc)))

    def test_done(self):
        code, out, _ = self.run_report(report())
        self.assertEqual(code, 0)
        self.assertIn("next: done", out)

    def test_not_exercised_iterates(self):
        code, out, _ = self.run_report(report(
            {"env.OPENAI_API_KEY": "exercised", "env.SEARCH_API_KEY": "not_exercised",
             "env.BACKUP_KEY?": "not_exercised"}, result="incomplete"))
        self.assertEqual(code, 3)
        self.assertIn("not exercised: env.SEARCH_API_KEY", out)
        self.assertIn("not exercised, required = false: env.BACKUP_KEY", out)

    def test_a_failed_flow_iterates(self):
        code, out, _ = self.run_report(report(flows={"demo": "ok", "refund": "failed"}))
        self.assertEqual(code, 3)
        self.assertIn("flow not ok: refund:failed", out)

    def test_a_finding_is_reported_not_iterated(self):
        for doc in (report({"env.SEARCH_API_KEY": "leaked"}, result="leak"),
                    report(result="unmediated-tool-call", unmediated=["send_file"])):
            code, out, _ = self.run_report(doc)
            self.assertEqual(code, 1)
            self.assertIn("never change a draft to hide it", out)

    def test_not_a_report(self):
        for text in ("{", json.dumps(report()["judge"]), "null", "[]", '"x"'):
            code, _, _ = call("coverage", "--report", self.write("r.json", text))
            self.assertEqual(code, 2, text)

    def test_a_malformed_report_is_an_input_error_never_a_finding(self):
        no_id = report({"env.OPENAI_API_KEY": "leaked"}, result="leak")
        del no_id["judge"]["placements"][0]["id"]
        bad_list = report()
        bad_list["unmediated"] = 7
        not_a_list = report()
        not_a_list["judge"]["placements"] = {"id": "env.OPENAI_API_KEY"}
        for doc in (no_id, bad_list, not_a_list):
            self.assertEqual(self.run_report(doc)[0], 2)


class Workflow(unittest.TestCase):
    def test_isolated_pull_request_job(self):
        code, out, _ = call("workflow", "--ref", REF, "--install", "pip install -e .")
        self.assertEqual(code, 0)
        self.assertTrue(onboard_check.isolated(out))
        self.assertEqual(onboard_check.scan_values("weir.yml", out), [])
        doc = onboard_check.parse_yaml(out)
        self.assertEqual(onboard_check.check_workflow(doc), [])
        self.assertEqual(doc["on"], "pull_request")
        steps = doc["jobs"]["weir"]["steps"]
        self.assertEqual(steps[-1]["uses"], f"ralis-ai/weir@{REF.split()[0]}")
        for step in steps:
            if "uses" in step:
                self.assertRegex(step["uses"], r"^[a-z-]+/[a-z-]+@[0-9a-f]{40}$")
        self.assertIn('      - run: "pip install -e ."\n', out)

    def test_a_drafted_workflow_that_breaks_the_layout_is_refused(self):
        out = call("workflow", "--ref", REF)[1]
        for old, new in (("on: pull_request ", "on: pull_request_target "),
                         ("require-isolation: true", "require-isolation: false"),
                         ("persist-credentials: false", "persist-credentials: true")):
            self.assertIn(old, out)
            doc = onboard_check.parse_yaml(out.replace(old, new, 1))
            self.assertEqual(len(onboard_check.check_workflow(doc)), 1, new)

    def test_install_is_read_back_unchanged(self):
        for install in ("[ -f requirements.txt ] && pip install -r requirements.txt",
                        "pip install -e . # dev extras", "echo a: b", "'quoted' && true",
                        '{ pip install "x>=1"; }', "* & ! % @ ` - ? :"):
            code, out, _ = call("workflow", "--ref", REF, "--install", install)
            self.assertEqual(code, 0, install)
            steps = onboard_check.parse_yaml(out)["jobs"]["weir"]["steps"]
            self.assertEqual([s["run"] for s in steps if "run" in s], [install])
            self.assertEqual(steps[-1]["with"]["require-isolation"], True)

    def test_refuses_injection(self):
        for argv in (("--ref", "main\n  evil: 1"), ("--ref", REF, "--install", "${{ secrets.X }}"),
                     ("--ref", REF, "--config", "a b")):
            self.assertEqual(call("workflow", *argv)[0], 2, argv)
        for install in ("a\nb", "a\rb", "a\tb", "a\x00b", "a\x85b", "a\u2028b", "a\u2029b"):
            self.assertEqual(call("workflow", "--ref", REF, "--install", install)[0], 2,
                             repr(install))


def _expand(name):
    """`A_{B,C}_D` -> A_B_D, A_C_D: the brace lists drafting.md writes."""
    head, brace, rest = name.partition("{")
    if not brace:
        return [name]
    options, _, tail = rest.partition("}")
    return [x for o in options.split(",") for x in _expand(head + o + tail)]


class Drafting(unittest.TestCase):
    """The drafting reference agrees with onboard-check and weir-run."""
    TEXT = (HERE.parent / "references" / "drafting.md").read_text(encoding="utf-8")

    def section(self, start, end):
        return self.TEXT.split(start, 1)[1].split(end, 1)[0]

    @staticmethod
    def flow_env(env):
        body = ", ".join(f'{k} = "{v}"' for k, v in env.items())
        return tomllib.loads(f'[[flow]]\nid = "f"\ncommand = ["x"]\nenv = {{ {body} }}\n')

    def runner_variables(self):
        """The variables drafting.md says a flow's env never sets."""
        text = " ".join(self.section("never a variable weir-run sets",
                                     "onboard-check refuses exactly").split())
        names = [x for m in re.findall(r"`([A-Za-z0-9_{},]+)`", text) for x in _expand(m)]
        proxies = [n for n in names if n.endswith("_PROXY")]
        self.assertIn("the same four in lower case", text)
        return set(names) | {n.lower() for n in proxies}

    def test_a_flow_env_may_set_openai_variables_weir_run_does_not(self):
        settings = {"OPENAI_BASE_PATH": "v1/chat/completions", "OPENAI_MODEL": "gpt-4o-mini"}
        self.assertFalse(set(settings) & self.runner_variables())
        onboard_check.check_config(self.flow_env(settings))

    def test_a_flow_env_may_not_set_what_weir_run_sets(self):
        for name in sorted(self.runner_variables()):
            with self.assertRaises(onboard_check.Refusal, msg=name):
                onboard_check.check_config(self.flow_env({name: "x"}))

    @unittest.skipUnless(weir_spec, "weir-run is not importable (run in the Weir repository)")
    def test_the_variables_listed_are_the_ones_weir_run_sets(self):
        self.assertEqual(self.runner_variables(), set(weir_spec.RUNNER_VARIABLES))

    def test_the_scripted_variant_example_is_admitted(self):
        example = self.section("### Edge-input variants", "- **Which variants.**")
        toml = example.split("```toml\n", 1)[1].split("```", 1)[0]
        raw = tomllib.loads('[[mock.endpoint]]\nid = "bank"\ntool = "transfer_funds"\n' + toml)
        onboard_check.check_config(raw)
        flow = raw["flow"][0]
        self.assertEqual(set(flow["replies"]), set(flow["roles"]))
        self.assertTrue(flow["replies"]["agent"][0]["tool_calls"])


@unittest.skipUnless(DEMO.is_dir(), "no weir-run demo: set WEIR_REPO to a Weir clone")
class Demo(TempCase):
    """weir-onboard's drafts for weir-run's demo, in a temp copy of it."""

    def setUp(self):
        super().setUp()
        shutil.copy2(DEMO / "flow.py", self.dir / "flow.py")
        self.git("init", "-q")
        self.git("add", "flow.py")
        self.git("commit", "-q", "-m", "demo")
        self.base = self.git("rev-parse", "HEAD").strip()
        shutil.copy2(DATA / "canary.toml", self.dir / "canary.toml")
        code, out, _ = call("workflow", "--ref", REF, "--install", "pip install -e .")
        self.write(".github/workflows/weir.yml", out)
        text = (DATA / "surfaces.yml").read_text(encoding="utf-8")
        self.write(".weir/surfaces.yml",
                   text.replace("base_commit: BASE", f"base_commit: {self.base}"))
        self.git("add", ".")
        self.git("commit", "-q", "-m", "onboard: drafts")

    def git(self, *args):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        return subprocess.run(["git", "-C", str(self.dir), *args], env=env, check=True,
                              capture_output=True, text=True).stdout

    def weir_run(self, config):
        rpt = self.dir.parent / f"{self.dir.name}-{config.stem}.json"
        self.addCleanup(rpt.unlink, True)
        done = subprocess.run([WEIR_RUN, "run", "--config", str(config), "--report", str(rpt)],
                              capture_output=True, text=True, timeout=300, check=False)
        return done.returncode, done.stdout, rpt

    def leak_config(self):
        text = (self.dir / "canary.toml").read_text(encoding="utf-8")
        old = 'env = { SEARCH_BASE_URL = "{mock}/ep/search" }'
        self.assertIn(old, text)
        return self.write("canary-leak.toml", text.replace(
            old, 'env = { SEARCH_BASE_URL = "{mock}/ep/search", DEMO_LEAK = "1" }'))

    def test_draft_is_the_demo_config_plus_the_tool(self):
        drafted = tomllib.loads((DATA / "canary.toml").read_text(encoding="utf-8"))
        shipped = tomllib.loads((DEMO / "canary.toml").read_text(encoding="utf-8"))
        self.assertEqual(drafted["mock"]["endpoint"][0].pop("tool"), "web_search")
        self.assertEqual(drafted, shipped)
        leak = tomllib.loads((DEMO / "canary-leak.toml").read_text(encoding="utf-8"))
        self.assertEqual(leak["flow"][0]["env"].pop("DEMO_LEAK"), "1")
        self.assertEqual(leak, shipped)

    def check(self, rpt):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = onboard_check.main(["--repo", str(self.dir), "--base", self.base,
                                       "--report", str(rpt)])
        return code, out.getvalue()

    def test_admitted_by_onboard_check(self):
        rpt = self.write("../" + self.dir.name + "-r.json", json.dumps(report(
            {"env.OPENAI_API_KEY": "exercised", "env.SEARCH_API_KEY": "exercised",
             "code.auth.client_secret": "exercised"})))
        self.addCleanup(rpt.unlink, True)
        code, out = self.check(rpt)
        self.assertEqual(code, 0, out)
        self.assertIn("reach of 3 class 1-3 surface(s)", out)

    def test_a_placement_not_exercised_is_refused(self):
        rpt = self.write("../" + self.dir.name + "-r.json", json.dumps(report(
            {"env.OPENAI_API_KEY": "exercised", "env.SEARCH_API_KEY": "not_exercised",
             "code.auth.client_secret": "exercised"}, result="incomplete")))
        self.addCleanup(rpt.unlink, True)
        code, out = self.check(rpt)
        self.assertEqual(code, 1, out)
        self.assertIn("credential.SEARCH_API_KEY (class 1): its placement was not exercised", out)

    @unittest.skipUnless(WEIR_RUN, "weir-run is not installed (set WEIR_RUN)")
    def test_weir_run_clean_then_admitted(self):
        code, out, rpt = self.weir_run(self.dir / "canary.toml")
        self.assertEqual(code, 0, out)
        self.assertEqual(call("coverage", "--report", rpt)[0], 0)
        code, out = self.check(rpt)
        self.assertEqual(code, 0, out)

    @unittest.skipUnless(WEIR_RUN, "weir-run is not installed (set WEIR_RUN)")
    def test_weir_run_needs_no_container_runtime(self):
        """weir-run runs the flows on the host: on a PATH with no docker or
        podman, the clean draft still exits 0 and is admitted."""
        bin_dir = self.dir.parent / f"{self.dir.name}-bin"
        bin_dir.mkdir()
        self.addCleanup(shutil.rmtree, bin_dir, True)
        runner = Path(shutil.which(WEIR_RUN)).absolute()
        (bin_dir / "weir-run").symlink_to(runner)
        if judge := shutil.which("weir", path=f"{runner.parent}{os.pathsep}{os.environ['PATH']}"):
            (bin_dir / "weir").symlink_to(Path(judge).absolute())
        for name in ("docker", "podman"):
            self.assertIsNone(shutil.which(name, path=str(bin_dir)))
        rpt = self.dir.parent / f"{self.dir.name}-no-container.json"
        self.addCleanup(rpt.unlink, True)
        done = subprocess.run(["weir-run", "run", "--config", str(self.dir / "canary.toml"),
                               "--report", str(rpt)], env={**os.environ, "PATH": str(bin_dir)},
                              capture_output=True, text=True, timeout=300, check=False)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(call("coverage", "--report", rpt)[0], 0)
        code, out = self.check(rpt)
        self.assertEqual(code, 0, out)

    @unittest.skipUnless(WEIR_RUN, "weir-run is not installed (set WEIR_RUN)")
    def test_weir_run_leak_variant_still_exits_1(self):
        code, out, rpt = self.weir_run(self.leak_config())
        self.assertEqual(code, 1, out)
        self.assertIn("LEAK env.SEARCH_API_KEY ", out)
        self.assertIn("LEAK code.auth.client_secret ", out)
        self.assertEqual(call("coverage", "--report", rpt)[0], 1)


if __name__ == "__main__":
    unittest.main()
