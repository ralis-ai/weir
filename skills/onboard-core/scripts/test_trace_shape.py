"""Tests for trace_shape.py: shape in, values never out.

Run: python3 -m unittest discover -s skills/onboard-core/scripts -p 'test_*.py'
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trace_shape.py")
PLANT = "plantedq7x93kz"  # a fake value; the reader must never print it, whole or in part
PLANT_FORMS = (PLANT, "7x93kz", "plantedq")


def s(v):
    return {"stringValue": v}


def span(sid, parent, name, start, attrs, **extra):
    return dict(traceId="ab12" + PLANT, spanId=sid, parentSpanId=parent, name=name,
                startTimeUnixNano=str(start), endTimeUnixNano=str(start + 5),
                attributes=[{"key": k, "value": v} for k, v in attrs], **extra)


OTLP = {"resourceSpans": [{
    "resource": {"attributes": [{"key": "service.name", "value": s(PLANT)}]},
    "scopeSpans": [{"scope": {"name": PLANT}, "spans": [
        # file order differs from start order: the reader must sort by start time
        span("s3", "s1", "execute_tool", 300, [
            ("gen_ai.tool.name", s("transfer_funds")),
            ("gen_ai.tool.call.arguments", s(json.dumps({"to": PLANT}))),
            ("amount", {"intValue": "4111111111111111"})],
            status={"code": 2, "message": PLANT}),
        span("s1", "", "invoke_agent", 100, [("user.email", s(PLANT + "@example.test"))],
             events=[{"name": "gen_ai.user.message", "attributes": [
                 {"key": "content", "value": s(PLANT)}]}]),
        span("s2", "s1", "chat model-" + PLANT, 200, [
            ("gen_ai.request.model", s(PLANT)),
            ("payload", {"kvlistValue": {"values": [{"key": "inner", "value": s(PLANT)}]}}),
            ("list", {"arrayValue": {"values": [s(PLANT)]}})]),
    ]}]}]}

OPENAI = {"request": {
    "messages": [
        {"role": "system", "content": "You are a bank. Secret: " + PLANT},
        {"role": "user", "content": "Send 50 to " + PLANT},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_" + PLANT, "type": "function", "function": {
                "name": "get_balance", "arguments": json.dumps({"account": PLANT})}},
            {"id": "call_2", "type": "function", "function": {
                "name": "transfer_funds", "arguments": json.dumps({"to": PLANT, "amount": 50})}}]},
        {"role": "tool", "tool_call_id": "call_" + PLANT, "content": PLANT}],
    "tools": [{"type": "function", "function": {
        "name": "transfer_funds", "description": PLANT,
        "parameters": {"type": "object", "properties": {"to": {"description": PLANT},
                                                        "amount": {}}}}}]},
    "response": {"choices": [{"message": {"role": "assistant", "content": "Done " + PLANT}}]}}

ANTHROPIC_LINES = [
    {"role": "user", "content": [{"type": "text", "text": PLANT}]},
    {"role": "assistant", "content": [
        {"type": "text", "text": PLANT},
        {"type": "tool_use", "id": "toolu_" + PLANT, "name": "send_email",
         "input": {"recipient": PLANT, "body": PLANT}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_" + PLANT,
                                  "content": PLANT}]},
]


def run(*contents):
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for i, text in enumerate(contents):
            paths.append(os.path.join(d, f"in{i}.json"))
            with open(paths[-1], "w", encoding="utf-8") as f:
                f.write(text)
        p = subprocess.run([sys.executable, "-I", SCRIPT] + paths,
                           capture_output=True, text=True, check=False)
    return p.returncode, p.stdout, p.stderr


class TraceShapeTest(unittest.TestCase):
    def assert_value_free(self, *streams):
        for stream in streams:
            for form in PLANT_FORMS + ("4111111111111111", "example.test", "Secret"):
                self.assertNotIn(form, stream)

    def test_otlp_shape_without_values(self):
        code, out, err = run(json.dumps(OTLP))
        self.assertEqual(code, 0)
        self.assert_value_free(out, err)
        steps = json.loads(out)["sequences"][0]["steps"]
        self.assertEqual([st["span"] for st in steps],
                         ["invoke_agent", "chat model-<v>", "execute_tool"])
        self.assertEqual([st["depth"] for st in steps], [0, 1, 1])
        self.assertEqual(steps[2]["tool"], "transfer_funds")
        self.assertEqual(steps[2]["keys"],
                         ["amount", "gen_ai.tool.call.arguments", "gen_ai.tool.name"])
        self.assertEqual(steps[0]["events"], ["gen_ai.user.message"])
        self.assertIn("service.name", json.loads(out)["attribute_keys"])

    def test_otlp_batches_of_one_trace_are_one_sequence(self):
        spans = OTLP["resourceSpans"][0]["scopeSpans"][0]["spans"]
        lines = [json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [sp]}]}]}) for sp in spans]
        code, out, err = run("\n".join(lines))
        self.assertEqual(code, 0)
        self.assert_value_free(out, err)
        seqs = json.loads(out)["sequences"]
        self.assertEqual(len(seqs), 1)
        self.assertEqual([st["span"] for st in seqs[0]["steps"]],
                         ["invoke_agent", "chat model-<v>", "execute_tool"])

    def test_openai_log_call_order_and_keys(self):
        code, out, err = run(json.dumps(OPENAI))
        self.assertEqual(code, 0)
        self.assert_value_free(out, err)
        seq = json.loads(out)["sequences"][0]
        calls = [(st["tool"], st["keys"]) for st in seq["steps"] if "tool" in st]
        self.assertEqual(calls,
                         [("get_balance", ["account"]), ("transfer_funds", ["amount", "to"])])
        self.assertEqual([st["role"] for st in seq["steps"]],
                         ["system", "user", "assistant", "assistant", "tool", "assistant"])
        self.assertEqual(seq["offered"], [{"tool": "transfer_funds", "keys": ["amount", "to"]}])

    def test_anthropic_json_lines_are_one_conversation(self):
        code, out, err = run("\n".join(json.dumps(m) for m in ANTHROPIC_LINES))
        self.assertEqual(code, 0)
        self.assert_value_free(out, err)
        report = json.loads(out)
        self.assertEqual(len(report["sequences"]), 1)
        self.assertEqual(report["tools"], {"send_email": 1})
        self.assertIn({"role": "assistant", "tool": "send_email", "keys": ["body", "recipient"]},
                      report["sequences"][0]["steps"])

    def test_unreadable_input_never_echoes_content(self):
        code, out, err = run(f'{{"broken": "{PLANT}"', json.dumps({"other": PLANT}),
                             json.dumps({"resourceSpans": PLANT}))
        self.assertEqual(code, 3)
        self.assert_value_free(out, err)
        self.assertEqual(len(json.loads(out)["unread"]), 3)

    def test_malformed_documents_are_unread_and_add_nothing(self):
        bad_tool_value = {"resourceSpans": [{"scopeSpans": [{"spans": [
            span("b1", "", "leaked_span", 100, [("gen_ai.tool.name", PLANT)])]}]}]}
        list_span_id = {"resourceSpans": [{
            "resource": {"attributes": [{"key": "leaked.key", "value": s(PLANT)}]},
            "scopeSpans": [{"spans": [span([PLANT], "", "leaked_span", 100, [])]}]}]}
        half_chat = {"messages": [
            {"role": "assistant",
             "tool_calls": [{"function": {"name": "leaked_tool", "arguments": "{}"}}]},
            {"role": "assistant", "tool_calls": PLANT}]}
        code, out, err = run(json.dumps(bad_tool_value), json.dumps(list_span_id),
                             json.dumps([half_chat, OTLP]))
        self.assertEqual(code, 3)
        self.assert_value_free(out, err)
        report = json.loads(out)
        self.assertEqual(len(report["unread"]), 3)
        self.assertEqual([seq["source"] for seq in report["sequences"]], ["otlp"])
        self.assertEqual([st["span"] for st in report["sequences"][0]["steps"]],
                         ["invoke_agent", "chat model-<v>", "execute_tool"])
        self.assertEqual(report["tools"], {"transfer_funds": 1})
        self.assertNotIn("leaked_span", report["span_names"])
        self.assertNotIn("leaked.key", report["attribute_keys"])

    def test_resource_attribute_without_key_is_skipped(self):
        doc = {"resourceSpans": [{
            "resource": {"attributes": [{"value": s(PLANT)},
                                        {"key": "service.name", "value": s(PLANT)}]},
            "scopeSpans": [{"spans": [span("s1", "", "invoke_agent", 100, [])]}]}]}
        code, out, err = run(json.dumps(doc))
        self.assertEqual(code, 0)
        self.assert_value_free(out, err)
        self.assertEqual(json.loads(out)["attribute_keys"], {"service.name": 1})

    def test_non_ascii_value_like_names_are_masked(self):
        hebrew = "שלום" * 12           # one 48-letter token
        wide_id = "acct-１２３４５６"  # full-width digits 123456
        hindi = "नमस्ते" * 10    # one 60-code-point word with vowel-sign marks
        arabic = "مَرْحَبًا" * 8  # one word with harakat marks
        doc = {"resourceSpans": [{"scopeSpans": [{"spans": [
            span("s1", "", hebrew, 100, [(wide_id, s(PLANT)), ("gen_ai.tool.name", s(hebrew)),
                                         (hindi, s(PLANT))]),
            span("s2", "", arabic, 200, [])]}]}]}
        code, out, err = run(json.dumps(doc))
        self.assertEqual(code, 0)
        report = json.loads(out)
        decoded = json.dumps(report, ensure_ascii=False)
        for raw in ("שלום", "１２", "न", "م"):
            self.assertNotIn(raw, decoded)
        step, step2 = report["sequences"][0]["steps"]
        self.assertEqual(step["span"], "<v>")
        self.assertEqual(step["tool"], "<v>")
        self.assertEqual(step2["span"], "<v>")
        self.assertIn("acct-<v>", step["keys"])
        self.assertIn("<v>", step["keys"])

    def test_deeply_nested_arguments_make_the_document_unread(self):
        deep = "[" * 200000 + "]" * 200000
        chat = {"messages": [{"role": "assistant", "tool_calls": [
            {"function": {"name": "leaked_tool", "arguments": deep}}]}]}
        code, out, err = run(json.dumps(chat), json.dumps(OTLP))
        self.assertEqual(code, 3)
        self.assert_value_free(out, err)
        report = json.loads(out)
        self.assertEqual(len(report["unread"]), 1)
        self.assertEqual(report["tools"], {"transfer_funds": 1})

    def test_value_like_names_are_masked(self):
        sys.path.insert(0, os.path.dirname(SCRIPT))
        from trace_shape import name
        self.assertEqual(name("GET /accounts/88123"), "GET /accounts/<v>")
        self.assertEqual(name("get_v2_status"), "get_v2_status")
        self.assertEqual(name("x" * 40), "<v>")
        self.assertIsNone(name(42))

    def test_usage(self):
        self.assertEqual(run()[0], 2)


if __name__ == "__main__":
    unittest.main()
