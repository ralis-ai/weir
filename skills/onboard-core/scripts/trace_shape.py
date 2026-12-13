#!/usr/bin/env python3
"""Value-free trace-shape reader (trace-shape/1).

Reads OTLP JSON traces and OpenAI-chat or Anthropic Messages logs and prints
only their shape: tool names, call order, span names and attribute keys.
Values never leave this process: no attribute value, message text, tool
argument, tool result, id or timestamp is printed. Names and keys pass a mask
that replaces any token with two or more digits, or longer than 32
characters, with <v>. Standard library only.

usage: trace_shape.py FILE...      (FILE: JSON or JSON lines; - for stdin)
exit 0 every input read | 2 usage or missing file | 3 some input not read
"""
import itertools
import json
import sys
import unicodedata

TOOL_NAME_KEYS = ("gen_ai.tool.name", "tool.name", "tool_name")
ROLES = ("system", "developer", "user", "assistant", "tool", "function")


def name(text):
    """A name or key, with value-like tokens masked; None if not a string."""
    if not isinstance(text, str):
        return None

    out = []
    for in_token, run in itertools.groupby(text, _token_char):
        run = "".join(run)
        if in_token:
            digits = sum(c.isdigit() for c in run)
            out.append("<v>" if digits >= 2 or len(run) > 32 else run)
        else:
            out.append("".join(c if c.isprintable() else " " for c in run))
    return "".join(out)[:128]


def _token_char(c):
    return c.isalnum() or unicodedata.category(c)[0] == "M"


def keys(obj):
    return sorted({name(k) for k in obj}) if isinstance(obj, dict) else []


class Shape:
    def __init__(self):
        self.sequences, self.unread, self.traces = [], [], {}
        self.tools, self.span_names, self.attribute_keys = {}, {}, {}

    def count(self, table, key):
        if key is not None:
            table[key] = table.get(key, 0) + 1

    # OTLP: resourceSpans -> scopeSpans (or instrumentationLibrarySpans) -> spans.
    # Spans are collected first, so a trace exported in several batches is one sequence.
    def otlp(self, doc):
        found, res_keys = [], []
        for rs in doc["resourceSpans"]:
            resource = rs.get("resource") or {}
            res_keys += [name(a.get("key")) for a in resource.get("attributes") or []]
            for ss in (rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []):
                for span in ss.get("spans") or []:
                    if not _well_formed(span):
                        raise TypeError("malformed span")
                    found.append(span)
        for k in res_keys:
            self.count(self.attribute_keys, k)
        for span in found:
            self.traces.setdefault(span.get("traceId"), []).append(span)

    def otlp_sequences(self):
        for spans in self.traces.values():
            parent = {s.get("spanId"): s.get("parentSpanId") for s in spans}

            def depth(sid, parent=parent):
                d, seen = 0, set()
                while parent.get(sid) and parent[sid] in parent and sid not in seen:
                    seen.add(sid)
                    sid, d = parent[sid], d + 1
                return d

            steps = []
            order = sorted(enumerate(spans),
                           key=lambda p: (_int(p[1].get("startTimeUnixNano")), p[0]))
            for _, span in order:
                attrs = span.get("attributes") or []
                step = {"span": name(span.get("name")), "depth": depth(span.get("spanId")),
                        "keys": sorted({name(a.get("key")) for a in attrs} - {None})}
                for a in attrs:
                    if a.get("key") in TOOL_NAME_KEYS:
                        step["tool"] = name((a.get("value") or {}).get("stringValue"))
                events = [name(e.get("name")) for e in span.get("events") or []]
                if events:
                    step["events"] = events
                self.count(self.span_names, step["span"])
                for k in step["keys"]:
                    self.count(self.attribute_keys, k)
                self.count(self.tools, step.get("tool"))
                steps.append(step)
            self.sequences.append({"source": "otlp", "steps": steps})

    # Chat logs: OpenAI chat messages and Anthropic Messages content blocks.
    def chat(self, messages, offered=()):
        steps = []
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = msg.get("role") if msg.get("role") in ROLES else "other"
            calls = []
            for tc in msg.get("tool_calls") or []:
                fn = (tc or {}).get("function") or {}
                calls.append((fn.get("name"), _args(fn.get("arguments"))))
            if isinstance(msg.get("function_call"), dict):
                fc = msg["function_call"]
                calls.append((fc.get("name"), _args(fc.get("arguments"))))
            content = msg.get("content")
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    calls.append((block.get("name"), block.get("input")))
            if role == "function":
                calls.append((msg.get("name"), None))
            if not calls:
                steps.append({"role": role})
            for tool, args in calls:
                steps.append({"role": role, "tool": name(tool), "keys": keys(args)})
        seq = {"source": "chat", "steps": steps}
        if offered:
            seq["offered"] = [_offered(t) for t in offered if isinstance(t, dict)]
        for step in steps:
            self.count(self.tools, step.get("tool"))
        self.sequences.append(seq)

    def document(self, doc):
        if _conversation(doc):
            self.chat(doc)
            return True
        if not isinstance(doc, dict):
            return False
        if "resourceSpans" in doc:
            self.otlp(doc)
        elif "request" in doc or "response" in doc:
            req, resp = doc.get("request") or {}, doc.get("response") or {}
            msgs = list(req.get("messages") or [])
            msgs += [c.get("message") for c in resp.get("choices") or [] if isinstance(c, dict)]
            if resp.get("role"):
                msgs.append(resp)
            self.chat(msgs, req.get("tools") or ())
        elif "messages" in doc or "choices" in doc:
            msgs = list(doc.get("messages") or [])
            msgs += [c.get("message") for c in doc.get("choices") or [] if isinstance(c, dict)]
            self.chat(msgs, doc.get("tools") or ())
        elif "role" in doc:
            self.chat([doc])
        else:
            return False
        return True

    def read(self, label, text):
        try:
            docs = [json.loads(text)]
        except (ValueError, RecursionError):
            docs = []
            for n, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        docs.append(json.loads(line))
                    except (ValueError, RecursionError):
                        self.unread.append({"file": label, "line": n, "reason": "not JSON"})
        if len(docs) > 1 and _conversation(docs):
            docs = [docs]  # JSON lines of messages: one conversation
        docs = [d for doc in docs
                for d in (doc if isinstance(doc, list) and not _conversation(doc) else [doc])]
        for doc in docs:
            try:
                known = self.document(doc)
            except (AttributeError, KeyError, RecursionError, TypeError):
                known = False  # malformed structure; the exception text is never printed
            if not known:
                self.unread.append({"file": label, "reason": "not an OTLP or chat document"})

    def report(self):
        self.otlp_sequences()
        return {"format": "trace-shape/1", "sequences": self.sequences, "tools": self.tools,
                "span_names": self.span_names, "attribute_keys": self.attribute_keys,
                "unread": self.unread}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return 0


def _conversation(doc):
    return (isinstance(doc, list) and bool(doc)
            and all(isinstance(m, dict) and "role" in m for m in doc))


def _well_formed(span):
    """A span whose every field the report reads has the OTLP JSON type."""
    if not isinstance(span, dict):
        return False
    attrs, events = span.get("attributes") or [], span.get("events") or []
    return (isinstance(attrs, list) and isinstance(events, list)
            and all(isinstance(x, dict) for x in attrs + events)
            and all(isinstance(a.get("value") or {}, dict) for a in attrs)
            and all(isinstance(span.get(k), (str, type(None)))
                    for k in ("traceId", "spanId", "parentSpanId")))


def _args(raw):
    try:
        return json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return None


def _offered(tool):
    fn = tool.get("function") if isinstance(tool.get("function"), dict) else tool
    schema = fn.get("parameters") or fn.get("input_schema") or {}
    return {"tool": name(fn.get("name")), "keys": keys(schema.get("properties"))}


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        sys.stderr.write(__doc__)
        return 2
    shape = Shape()
    for path in argv:
        try:
            if path == "-":
                text = sys.stdin.read()
            else:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
        except OSError:
            sys.stderr.write("trace_shape: cannot read an input file\n")
            return 2
        shape.read(path, text)
    json.dump(shape.report(), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 3 if shape.unread else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
