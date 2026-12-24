"""Tests for onboard_check.py, the Weir half of the fixed admissibility check.

Every credential-shaped value here is an obvious fixture, built at run time.
Run: python3 -m unittest discover -s skills/onboard-check/scripts -p 'test_*.py'
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "onboard_check.py"
sys.path.insert(0, str(HERE))
import onboard_check  # noqa: E402

try:  # weir-run itself, when it is importable: in the Weir repository, under `uv run`
    from weir_run import config as weir_config
    from weir_run import shapes as weir_shapes
    from weir_run import spec as weir_spec
except ImportError:
    weir_config = weir_shapes = weir_spec = None

NOT_FAKE = "sk-proj-" + "abcdefgh23456789" * 3  # key-shaped, no fake marker: refused

CANARY = """\
[[mock.endpoint]]
id = "bank"
credential_fields = ["header:x-api-key"]
tool = "transfer_funds"

[[placement]]
id = "env.BANK_API_KEY"
kind = "env"
provider = "bank"

[[flow]]
id = "transfer-basic"
command = ["{python}", "examples/transfer.py"]
env = { BANK_BASE_URL = "{mock}/ep/bank" }

[[flow]]
id = "lookup"
command = ["{python}", "examples/lookup.py"]
"""

# A flow on weir-run's per-flow scripted replies: an agent and a simulated
# user, the agent offered an ordering tie.
SCRIPTED = """\

[[flow]]
id = "tie-order"
command = ["{python}", "examples/chat.py"]
roles = { agent = ["agent-model"], user = ["user-model"] }

[[flow.replies.agent]]
text = "Sending it."
tool_calls = [{ name = "transfer_funds", arguments = { amount = "five", at = "{mock}/ep/bank" } }]
finish = "tool_calls"

[[flow.replies.agent]]
text = "Two, then one."

[[flow.replies.user]]
text = "Thanks, that is all."

[[flow.replies."*"]]
text = "Done."
"""

SURFACES = """\
version: 1
status: {status}
approved_by: {approver}
mode: onboarding
base_commit: {base}
surfaces:
  - id: tool.transfer_funds       # posts a transfer
    kind: tool
    class: 2
    evidence: [src/bank.py:41]
    reason: posts a transfer to the core banking API
    flows: [{flows}]
  - id: credential.BANK_API_KEY
    kind: credential
    class: 1
    evidence: ["src/bank.py:12"]
    reason: read from the environment and sent in the bank client's auth header
    flows: [transfer-basic]
not_covered: []
"""

# weir-run's demo config (packages/weir-run/demo/canary.toml).
DEMO_CONFIG = ('[mock]\noauth = true\n[[mock.endpoint]]\nid = "search"\n'
               'credential_fields = ["header:x-api-key"]\n[[placement]]\n'
               'id = "env.OPENAI_API_KEY"\nkind = "env"\nshape = "openai"\nprovider = "model"\n'
               '[[placement]]\nid = "code.auth.client_secret"\nkind = "code"\n'
               'provider = "oauth"\n[[flow]]\nid = "demo"\ncommand = ["{python}", "flow.py"]\n'
               'timeout_seconds = 60\nenv = { SEARCH_BASE_URL = "{mock}/ep/search" }\n')

# Each appended to CANARY breaks one of weir-run's config rules.
FILE_PLACEMENT = (
    '[[placement]]\nid = "file.dotenv.K"\nkind = "file"\nfile = "~/.env"\nformat = "dotenv"\n'
    'key = "K"\n'
)
WORK_FLOW = '[[flow]]\nid = "w"\ncommand = ["x"]\nwork_folder = true\n'

CONFIG_BREAKS = (
    '[[placement]]\nid = "env.X"\nkind = "settings-file"\n',
    FILE_PLACEMENT.replace("~/.env", "../.env"),
    FILE_PLACEMENT.replace('format = "dotenv"', 'format = "yaml"'),
    FILE_PLACEMENT.replace('file = "~/.env"', 'file = ".env"'),  # no flow has a work folder
    FILE_PLACEMENT + 'variable = "K"\n',
    FILE_PLACEMENT + 'section = 1\n',
    '[[placement]]\nid = "env.X"\nkind = "env"\nsection = "s"\n',
    '[[flow]]\nid = "w"\ncommand = ["x"]\ncwd = "."\nwork_folder = true\n',
    '[[flow]]\nid = "w"\ncommand = ["x"]\ntemplate = "t"\n',
    '[[flow]]\nid = "w"\ncommand = ["x"]\nhome_template = 1\n',
    '[[placement]]\nid = "env.PATH"\nkind = "env"\n',
    '[[placement]]\nid = "env.X"\nkind = "env"\nprovider = "nowhere"\n',
    '[[flow]]\nid = "f"\ncommand = ["x"]\nenv = { OPENAI_HOST = "{mock}" }\n',  # weir-run sets it
    '[[flow]]\nid = "f"\ncommand = ["x"]\nenv = { ANTHROPIC_HOST = "{mock}" }\n',
    '[mock]\ntool_calls = "all"\n', '[surprise]\n')

# Each (old, new) in SCRIPTED breaks one of weir-run's scripted-reply rules.
SCRIPT_BREAKS = (
    ('finish = "tool_calls"', 'finish = "end_turn"'),  # not a finish
    ('agent = ["agent-model"]', 'agent = []'),  # a role with no model
    ('user = ["user-model"]', 'user = ["agent-model"]'),  # model in two roles
    ('user = ["user-model"]', '"*" = ["user-model"]'),  # '*' is not a role
    ("[[flow.replies.user]]", "[[flow.replies.critic]]"),  # undeclared role
    ('name = "transfer_funds"', 'name = "transfer funds"'),  # not a tool name
    ('text = "Thanks, that is all."', 'finish = "stop"'),  # no text or call
    ('amount = "five"', "amount = nan"),  # not JSON
    ('amount = "five"', "amount = 2026-12-11"))  # not JSON
# A declared role with no replies.
NO_USER = SCRIPTED.split("[[flow.replies.user]]")[0] + SCRIPTED.split(
    'text = "Thanks, that is all."\n')[1]

WORKFLOW = ("on: pull_request\njobs:\n  weir:\n    steps:\n      - uses: actions/checkout@v4\n"
            "        with:\n          persist-credentials: false\n"
            "      - uses: ralis-ai/weir@v1\n        with:\n          require-isolation: true\n")


def chat(result=True):
    messages = [
        {"role": "user", "content": "send five"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function",
         "function": {"name": "transfer_funds", "arguments": json.dumps({"amount": 5})}}]}]
    if result:
        messages.append({"role": "tool", "tool_call_id": "c1", "content": "ok"})
    return {"request": {"messages": messages}}


def report(state="exercised", status="ok"):
    return {"schema": "canary-report/2", "result": "clean", "exit_code": 0, "judge": {
        "schema": "canary-report/1", "flows": [{"id": "transfer-basic", "status": status}],
        "placements": [{"id": "env.BANK_API_KEY", "kind": "env", "required": True,
                        "state": state, "evidence": [], "hits": 0}]}}


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.write("src/bank.py", "x = 1\n" * 60)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "the commit the skill read")
        self.base = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], check=True,
                                   capture_output=True, text=True).stdout.strip()
        self.write("canary.toml", CANARY)
        self.write(".weir/surfaces.yml", self.surfaces())
        self.write(".github/workflows/weir.yml", WORKFLOW)
        self.report = self.extra("report.json", json.dumps(report()))
        self.trace = self.extra("trace.json", json.dumps(chat()))

    def tearDown(self):
        self.tmp.cleanup()

    def surfaces(self, status="proposed", approver="null", flows="transfer-basic"):
        return SURFACES.format(status=status, approver=approver, flows=flows, base=self.base)

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def extra(self, name, text):
        path = Path(self.tmp.name) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def run_check(self, *extra, capture=True):
        args = ["--repo", str(self.repo)]
        if capture:
            args += ["--report", self.report, "--trace", f"transfer-basic={self.trace}"]
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), *args, *extra],
                           capture_output=True, text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c",
                        "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
                       check=True, capture_output=True)

    # -- admitted -------------------------------------------------------------

    def test_a_complete_draft_is_admitted(self):
        code, out = self.run_check()
        self.assertEqual(code, 0, out)
        self.assertIn("onboard-check (weir): admitted", out)
        self.assertIn("reach of 2 class 1-3 surface(s)", out)

    def test_weir_runs_demo_config_is_admitted(self):
        self.write("canary.toml", DEMO_CONFIG)
        os.remove(self.repo / ".weir/surfaces.yml")
        self.assertEqual(self.run_check(capture=False)[0], 0)

    # -- schema ---------------------------------------------------------------

    def test_an_unknown_config_key_is_refused(self):
        self.write("canary.toml", CANARY.replace('provider = "bank"', 'providr = "bank"'))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("schema: canary.toml: placement env.BANK_API_KEY: unknown key 'providr'", out)
        self.assertNotIn("no capture for flow", out)
        self.assertEqual(self.run_check("--trace", "transfer-basic")[0], 2)

    def test_config_rules_mirror_weir_run(self):
        for bad in CONFIG_BREAKS:
            with self.assertRaises(onboard_check.Refusal, msg=bad):
                onboard_check.check_config(tomllib.loads(CANARY + bad))
        with self.assertRaises(onboard_check.Refusal):
            onboard_check.check_config({})  # no flow
        with self.assertRaises(onboard_check.Refusal):
            onboard_check.check_config(tomllib.loads('export = 1\n' + CANARY))
        onboard_check.check_config(tomllib.loads('export = "capture.jsonl"\n' + CANARY))
        onboard_check.check_config(tomllib.loads('telemetry = "none"\n' + CANARY))
        with self.assertRaises(onboard_check.Refusal):
            onboard_check.check_config(tomllib.loads('telemetry = "some"\n' + CANARY))

    def test_a_scripted_flow_is_admitted(self):
        self.write("canary.toml", CANARY + SCRIPTED)
        self.write(".weir/surfaces.yml", self.surfaces(flows="transfer-basic, tie-order"))
        code, out = self.run_check()
        self.assertEqual(code, 0, out)
        onboard_check.check_config(tomllib.loads(CANARY + SCRIPTED))

    def test_a_misspelled_key_in_a_scripted_flow_is_refused(self):
        for old, new, msg in (
                ('text = "Two', 'txt = "Two', "replies.agent turn 2: unknown key 'txt'"),
                ("arguments = {", "args = {",
                 "replies.agent turn 1 tool_calls: unknown key 'args'"),
                ('finish = "tool_calls"', 'finish_reason = "tool_calls"',
                 "replies.agent turn 1: unknown key 'finish_reason'"),
                ("roles = {", "role = {", "flow tie-order: unknown key 'role'"),
                ('text = "Done."', 'extra = 1\ntext = "Done."',
                 'flow tie-order replies.* turn 1: unknown key \'extra\'')):
            self.write("canary.toml", CANARY + SCRIPTED.replace(old, new, 1))
            code, out = self.run_check()
            self.assertEqual(code, 1, f"{new}: {out}")
            self.assertIn("schema: canary.toml: flow tie-order", out)
            self.assertIn(msg, out)

    def test_scripted_reply_rules_mirror_weir_run(self):
        for old, new in SCRIPT_BREAKS:
            with self.assertRaises(onboard_check.Refusal, msg=new):
                onboard_check.check_config(tomllib.loads(CANARY + SCRIPTED.replace(old, new, 1)))
        with self.assertRaises(onboard_check.Refusal):
            onboard_check.check_config(tomllib.loads(CANARY + NO_USER))

    def test_a_key_in_scripted_replies_is_refused_and_never_printed(self):
        for old, new in (('"Two, then one."', f'"Use {NOT_FAKE} for it."'),
                         ('amount = "five"', f'amount = "five", note = "{NOT_FAKE}"')):
            text = CANARY + SCRIPTED.replace(old, new, 1)
            line = next(n for n, t in enumerate(text.splitlines(), 1) if NOT_FAKE in t)
            self.write("canary.toml", text)
            code, out = self.run_check()
            self.assertEqual(code, 1, f"{new}: {out}")
            self.assertIn(f"values: canary.toml:{line}: a credential-shaped value", out)
            self.assertNotIn(NOT_FAKE[8:20], out)

    def test_surface_map_rules(self):
        for old, new in (("class: 2", "class: 5"),  # outside the tool kind's classes
                         ("class: 2", "class: 9"),
                         ("src/bank.py:41", "src/bank.py:99"),  # past the file's end
                         ("src/bank.py:41", "/etc/passwd:1"),
                         ("kind: tool", "kind: tool\n    owner: me"),
                         ("[transfer-basic]", "[no-such-flow]")):
            self.write(".weir/surfaces.yml", self.surfaces().replace(old, new, 1))
            code, out = self.run_check()
            self.assertEqual(code, 1, f"{new}: {out}")
            self.assertIn("schema: .weir/surfaces.yml", out)

    def test_evidence_is_read_at_base_commit(self):
        self.write("src/bank.py", "x = 1\n" * 100)  # line 99 exists only in the working tree
        self.write(".weir/surfaces.yml", self.surfaces().replace("bank.py:41", "bank.py:99"))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("evidence src/bank.py:99 is not a line at base_commit", out)
        self.write(".weir/surfaces.yml", self.surfaces())
        os.remove(self.repo / "src/bank.py")  # gone from the working tree, there at base_commit
        self.assertEqual(self.run_check()[0], 0)

    def test_a_missing_or_unknown_base_commit_is_refused(self):
        line = f"base_commit: {self.base}\n"
        for new in ("", "base_commit: 0000000\n", "base_commit: HEAD\n"):
            self.write(".weir/surfaces.yml", self.surfaces().replace(line, new))
            code, out = self.run_check()
            self.assertEqual(code, 1, f"{new!r}: {out}")
            self.assertIn("schema: .weir/surfaces.yml: base_commit", out)

    def test_an_all_digit_base_commit_with_a_leading_zero_resolves(self):
        tree = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD^{tree}"],
                              check=True, capture_output=True, text=True).stdout.strip()
        for n in range(100000):  # a commit whose short id reads as a number with a leading 0
            body = (f"tree {tree}\nauthor t <t@example.invalid> 0 +0000\n"
                    f"committer t <t@example.invalid> 0 +0000\n\nmap {n}\n").encode()
            sha = hashlib.sha1(b"commit %d\0" % len(body) + body).hexdigest()
            if sha[0] == "0" and sha[:7].isdigit():
                break
        subprocess.run(["git", "-C", str(self.repo), "hash-object", "-t", "commit", "-w",
                        "--stdin"], input=body, check=True, capture_output=True)
        self.assertEqual(onboard_check.parse_yaml(f"base_commit: {sha[:7]}\n"),
                         {"base_commit": sha[:7]})
        self.write(".weir/surfaces.yml", self.surfaces().replace(self.base, sha[:7]))
        code, out = self.run_check()
        self.assertEqual(code, 0, out)

    def test_yaml_reads_the_layout_example(self):
        layout = (HERE.parents[1] / "onboard-core/references/output-layout.md").read_text()
        doc = onboard_check.parse_yaml(layout.split("```yaml")[1].split("```")[0])
        first = doc["surfaces"][0]
        self.assertEqual((first["class"], first["also"], doc["approved_by"]), (2, [3], None))
        self.assertEqual(doc["surfaces"][2]["class"], "review")

    def test_yaml_outside_the_subset_is_refused(self):
        for text in ("a: &x 1\nb: *x\n", "a: |\n  text\n", "a: {b: 1}\n", "a: 1\na: 2\n",
                     "a:\n  - 1\n   - 2\n"):
            with self.assertRaises(onboard_check.Refusal, msg=text):
                onboard_check.parse_yaml(text)

    # -- values ---------------------------------------------------------------

    def test_a_credential_shaped_value_is_refused_and_never_printed(self):
        self.write("canary.toml", CANARY.replace('"{mock}/ep/bank"', f'"{NOT_FAKE}"'))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("values: canary.toml:14: a credential-shaped value (openai_api_key)", out)
        self.assertNotIn(NOT_FAKE[8:20], out)

    def test_a_value_under_a_credential_name_is_refused(self):
        self.write(".github/workflows/weir.yml", WORKFLOW + "        env:\n"
                   "          BANK_API_KEY: Qm9va2tlZXBlcjk4\n")
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("(credential_field)", out)
        self.assertNotIn("Qm9va2tlZXBlcjk4", out)

    def test_a_credential_shaped_id_is_never_printed(self):
        token = "ghp_" + "a1B2c3D4e5" * 4
        self.write(".weir/surfaces.yml", self.surfaces().replace("BANK_API_KEY", token))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("reach: ? (class 1): no [[placement]] plants it", out)
        self.assertNotIn(token[4:], out)

    def test_generated_fakes_and_references_are_admitted(self):
        for value in ("sk-proj-" + "FAKE" + "abcdefgh23456789" * 3, "sk-proj-" + "x" * 48,
                      "ghp_" + "EXAMPLE" + "a1b2c3d4e5" * 3, "AKIAIOSFODNN7EXAMPLE",
                      "${{ secrets.BANK_API_KEY }}"):
            self.assertEqual(onboard_check.scan_values("f", f"BANK_API_KEY: {value}\n"), [], value)
        self.assertTrue(onboard_check.scan_values("f", "-----BEGIN RSA PRIVATE KEY-----\n"))

    # -- workflow -------------------------------------------------------------

    def test_a_workflow_that_breaks_the_layout_is_refused(self):
        for old, new, msg in (
                ("on: pull_request\n", "on: pull_request_target\n",
                 "triggers on pull_request_target"),
                ("on: pull_request\n", "on: [push, pull_request_target]\n",
                 "triggers on pull_request_target"),
                ("on: pull_request\n", "on:\n  pull_request_target:\n",
                 "triggers on pull_request_target"),
                ("          require-isolation: true\n", "          config: canary.toml\n",
                 "a ralis-ai/weir step without require-isolation: true"),
                ("require-isolation: true", "require-isolation: false",
                 "a ralis-ai/weir step without require-isolation: true"),
                ("ralis-ai/weir@v1", "someone/else@v1", "no ralis-ai/weir step"),
                ("persist-credentials: false", "persist-credentials: true",
                 "an actions/checkout step without persist-credentials: false"),
                ("        with:\n          persist-credentials: false\n", "",
                 "an actions/checkout step without persist-credentials: false")):
            self.write(".github/workflows/weir.yml", WORKFLOW.replace(old, new, 1))
            code, out = self.run_check()
            self.assertEqual(code, 1, f"{new}: {out}")
            self.assertIn(f"workflow: .github/workflows/weir.yml: {msg}", out)

    def test_a_workflow_outside_the_subset_is_not_checked(self):
        self.write(".github/workflows/weir.yml", WORKFLOW + "      - run: |\n          make\n")
        code, out = self.run_check()
        self.assertEqual(code, 3, out)
        self.assertIn("workflow: .github/workflows/weir.yml: YAML outside the subset", out)
        checked = next(line for line in out.splitlines() if line.startswith("Checked: "))
        self.assertNotIn("workflow rules", checked)
        self.write(".github/workflows/weir.yml", WORKFLOW)
        code, out = self.run_check()
        self.assertEqual(code, 0, out)
        self.assertIn("workflow rules of .github/workflows/weir.yml", out.splitlines()[-1])

    # -- reach ----------------------------------------------------------------

    def test_a_tool_reached_without_a_result_is_refused(self):
        self.trace = self.extra("trace.json", json.dumps(chat(result=False)))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("reach: tool.transfer_funds (class 2): no listed flow reached transfer_funds",
                      out)

    def test_an_unlisted_flow_that_reached_it_is_named(self):
        self.write(".weir/surfaces.yml", self.surfaces(flows="lookup"))
        lookup = self.extra("lookup.json", json.dumps(chat(result=False)))
        code, out = self.run_check("--trace", f"lookup={lookup}")
        self.assertEqual(code, 1, out)
        self.assertIn("unlisted flow transfer-basic did", out)

    def test_a_high_class_surface_with_no_flow_is_refused(self):
        self.write(".weir/surfaces.yml", self.surfaces(flows=""))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("reach: tool.transfer_funds (class 2): lists no flow", out)

    def test_an_unexercised_credential_is_refused(self):
        self.report = self.extra("report.json", json.dumps(report(state="not_exercised")))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("credential.BANK_API_KEY (class 1): its placement was not exercised", out)

    def test_a_proposal_does_not_drop_an_approved_obligation(self):
        self.write(".weir/surfaces.yml", self.surfaces("approved", "a-named-person"))
        proposal = self.surfaces().replace("    class: 2\n", "    class: 8\n")
        self.write(".weir/surfaces.proposed.yml", proposal)
        self.trace = self.extra("trace.json", json.dumps(chat(result=False)))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("reach: tool.transfer_funds (class 2): no listed flow reached", out)

    def test_otlp_tool_span_with_a_result_key_reaches(self):
        attrs = [("gen_ai.tool.name", "transfer_funds"), ("gen_ai.tool.call.result", "ok")]
        span = {"traceId": "t1", "spanId": "s1", "name": "execute_tool", "startTimeUnixNano": "1",
                "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs]}
        otlp = {"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}
        self.trace = self.extra("trace.json", json.dumps(otlp))
        self.assertEqual(self.run_check()[0], 0)

    def test_no_capture_is_incomplete(self):
        code, out = self.run_check(capture=False)
        self.assertEqual(code, 3, out)
        self.assertIn("no weir-run report given", out)
        self.assertIn("no capture for flow transfer-basic", out)

    # -- watches less ---------------------------------------------------------

    def test_a_proposal_that_narrows_an_approved_surface_needs_sign_off(self):
        self.write(".weir/surfaces.yml", self.surfaces("approved", "a-named-person"))
        proposal = self.surfaces(flows="lookup").replace("    class: 2\n", "    class: 8\n")
        self.write(".weir/surfaces.proposed.yml", "\n".join(proposal.splitlines()[:12]) + "\n")
        code, out = self.run_check()
        self.assertEqual(code, 4, out)
        self.assertIn("surface tool.transfer_funds no longer owes class 2 (never applied)", out)
        self.assertIn("drops flow transfer-basic (never applied)", out)

    def test_a_proposal_beside_an_unapproved_map_is_refused(self):
        self.write(".weir/surfaces.proposed.yml", self.surfaces())
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("written only beside an approved", out)

    def test_removals_against_the_base_need_sign_off(self):
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        lookup = CANARY.index("[[flow]]\nid = \"lookup\"")
        self.write("canary.toml", CANARY[:lookup].replace('provider = "bank"',
                                                          'provider = "bank"\nrequired = false'))
        os.remove(self.repo / ".github/workflows/weir.yml")
        self.write(".weir/surfaces.yml", "\n".join(self.surfaces().splitlines()[:12]) + "\n")
        code, out = self.run_check("--base", "HEAD")
        self.assertEqual(code, 4, out)
        for item in ("canary.toml: flow lookup removed",
                     "canary.toml: placement env.BANK_API_KEY no longer required",
                     ".weir/surfaces.yml: surface credential.BANK_API_KEY removed",
                     ".github/workflows/weir.yml: require-isolation: true removed"):
            self.assertIn(item, out)

    def test_a_commented_out_isolation_needs_sign_off(self):
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.write(".github/workflows/weir.yml", WORKFLOW.replace("require-", "# require-"))
        code, out = self.run_check("--base", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("a ralis-ai/weir step without require-isolation: true", out)
        self.assertIn(".github/workflows/weir.yml: require-isolation: true removed", out)

    def test_a_flow_style_isolation_removed_needs_sign_off(self):
        self.write(".github/workflows/weir.yml", "jobs:\n  weir:\n    steps:\n"
                   "      - uses: ralis-ai/weir@v1\n        with: { require-isolation: true }\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.write(".github/workflows/weir.yml", WORKFLOW.replace("true", "false"))
        code, out = self.run_check("--base", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("a ralis-ai/weir step without require-isolation: true", out)
        self.assertIn(".github/workflows/weir.yml: require-isolation: true removed", out)

    # -- usage ----------------------------------------------------------------

    def test_invalid_toml_with_a_trace_is_refused_with_a_report(self):
        self.write("canary.toml", CANARY.replace("[[flow]]", "[[flow]", 1))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("schema: canary.toml is not valid TOML", out)

    def test_usage_and_input_errors_exit_2(self):
        self.assertEqual(self.run_check("--trace", "transfer-basic")[0], 2)
        self.assertEqual(self.run_check("--trace", "nope=x")[0], 2)
        self.assertEqual(self.run_check("--base", "no-such-ref")[0], 2)
        self.report = self.extra("report.json", "{}")
        self.assertEqual(self.run_check()[0], 2)
        self.report = self.extra("report.json", json.dumps(report()["judge"]))  # a bare /1
        self.assertEqual(self.run_check()[0], 2)
        empty = [sys.executable, "-I", str(SCRIPT), "--repo", self.tmp.name]  # no draft
        self.assertEqual(subprocess.run(empty, capture_output=True, check=False).returncode, 2)


@unittest.skipUnless(weir_config, "weir-run is not importable (run in the Weir repository)")
class MirrorsWeirRun(unittest.TestCase):
    """The config rules are mirrored from weir-run, so weir-run judges the
    mirror: its own key sets, names and patterns, and its own verdict on
    every config these tests write."""

    def test_keys_names_and_patterns_are_weir_runs(self):
        for section, theirs in (("config", "_TOP"), ("mock", "_MOCK"),
                                ("mock.endpoint", "_ENDPOINT"), ("placement", "_PLACEMENT"),
                                ("flow", "_FLOW"), ("turn", "_TURN"), ("call", "_CALL")):
            self.assertEqual(onboard_check.KEYS[section], getattr(weir_config, theirs), section)
        self.assertEqual(onboard_check.RUNNER_VARS, set(weir_spec.RUNNER_VARIABLES))
        self.assertEqual(onboard_check.SHAPES, set(weir_shapes.SHAPES))
        self.assertEqual(onboard_check.BUILTIN, weir_spec.BUILTIN_ENDPOINTS)
        self.assertEqual(onboard_check.FINISH, weir_spec.FINISH_REASONS)
        self.assertEqual(onboard_check.DEFAULT_ROLE, weir_spec.DEFAULT_ROLE)
        self.assertEqual(onboard_check.UNMOCKED, weir_spec.UNMOCKED)
        self.assertEqual(onboard_check.PLANTED_KINDS, weir_spec.PLANTED_KINDS)
        self.assertEqual(onboard_check.TOOL_CALL_MODES, weir_spec.TOOL_CALL_MODES)
        self.assertEqual(onboard_check.TOOL_CALL_MODES[0], weir_spec.MockSpec().tool_calls)
        self.assertEqual(onboard_check.FIELD_LOCATIONS, weir_spec.FIELD_LOCATIONS)
        self.assertEqual(onboard_check.FIELD_NAME_RE.pattern, weir_spec.FIELD_NAME_RE.pattern)
        for field in ("header:x-api-key", "query:key", "body:a.b-c_d", "cookie:x", "header:",
                      "header:a b", "body:" + "x" * 65):
            try:
                weir_spec.CredentialField.parse(field)
                theirs = True
            except weir_spec.SpecError:
                theirs = False
            self.assertEqual(bool(onboard_check.FIELD_RE.fullmatch(field)), theirs, field)
        for mine, theirs in (("ID_RE", "ID_RE"), ("VAR_RE", "VARIABLE_RE"),
                             ("ENDPOINT_RE", "ENDPOINT_ID_RE"), ("HOST_RE", "HOST_RE"),
                             ("TOOL_RE", "TOOL_NAME_RE")):
            self.assertEqual(getattr(onboard_check, mine).pattern,
                             getattr(weir_spec, theirs).pattern, mine)

    def test_weir_run_gives_the_same_verdict(self):
        admitted = [CANARY, CANARY + FILE_PLACEMENT + WORK_FLOW, CANARY + SCRIPTED,
                    DEMO_CONFIG, 'export = "capture.jsonl"\n' + CANARY]
        refused = ([CANARY + bad for bad in CONFIG_BREAKS] + [CANARY + NO_USER, "",
                   'export = 1\n' + CANARY]
                   + [CANARY + SCRIPTED.replace(old, new, 1) for old, new in SCRIPT_BREAKS])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "canary.toml"
            for text, expected in [(t, True) for t in admitted] + [(t, False) for t in refused]:
                path.write_text(text, encoding="utf-8")
                try:
                    weir_config.load(path)
                    theirs = True
                except weir_spec.SpecError:
                    theirs = False
                try:
                    onboard_check.check_config(tomllib.loads(text))
                    mine = True
                except onboard_check.Refusal:
                    mine = False
                self.assertEqual((mine, theirs), (expected, expected), text)


if __name__ == "__main__":
    unittest.main()
