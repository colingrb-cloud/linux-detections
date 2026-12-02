#!/usr/bin/env python3
"""Replay audit events against the Sigma rules.

`sigma check` only proves a rule is well-formed. This proves a rule matches the
event its own trigger produced, and stays quiet on the events its filters are
meant to drop.

Every event file names its rule in a header comment (`# ... rule: <file>.yml`).
An optional `# expect: no-match` header turns the file into a must-not-fire
case: the check fails if the rule fires on it. Without it the rule must match.

Two directories are replayed:

* tests/sample-events/    events captured in the lab. Only these count as "the
                          rule has a sample" for the status check below.
* tests/synthetic-events/ hand-edited variants of captured events, used to pin
                          filter logic (e.g. "the nightly backup stays quiet,
                          rsync from a sudo session still fires"). Each says
                          in its header what was changed. They test what the
                          rule author believes an event looks like, not what
                          the lab actually produces.

How a sample becomes something a rule can match
-----------------------------------------------
Raw auditd writes one event as several records sharing an event id. The rules
in this repo match fields that span those records, which is the coalesced view
described in docs/lab-setup.md. This script rebuilds that view:

* logsource service `auditd`: all records of an event are merged into one
  document, raw auditd field names kept. `type` matches any record type in the
  event. An event with several PATH records yields one document per PATH
  record, so `name` and `nametype` are always taken from the same record.
* logsource category `process_creation`: only events with an EXECVE record
  count. `Image` is the SYSCALL `exe`, `CommandLine` is the EXECVE arguments
  joined with spaces. Parent fields (ParentImage, ParentCommandLine) cannot be
  derived from an audit event and are absent.

This is a model of the pipeline, not the pipeline: it checks rule logic against
raw auditd field names, the same assumption the rules themselves make.

Exit status is 1 if any rule misses an event it should match, fires on a
must-not-fire event, an event file names no known rule, or a rule that is not
`experimental` has no captured sample that it matches.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaCasedString,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

REPO = Path(__file__).resolve().parent.parent
RULES_DIR = REPO / "rules"
SAMPLES_DIR = REPO / "tests" / "sample-events"
SYNTHETIC_DIR = REPO / "tests" / "synthetic-events"

# auditd hex-encodes these when the value holds spaces or control characters
HEX_ENCODED_FIELDS = {"proctitle", "name", "exe", "comm", "cwd"}
RECORD_RE = re.compile(r"^type=(\S+)\s+msg=audit\(([^)]+)\):\s*(.*)$")
PAIR_RE = re.compile(r'([\w-]+)=("(?:[^"\\]|\\.)*"|\S*)')
RULE_HEADER_RE = re.compile(r"\brule:\s*(\S+\.yml)")
EXPECT_HEADER_RE = re.compile(r"^#\s*expect:\s*(\S+)")


class Unsupported(Exception):
    """The rule uses a Sigma feature this replay does not evaluate."""


# ---------------------------------------------------------------- samples ---

def decode_value(field: str, raw: str) -> str:
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1]
    is_arg = re.fullmatch(r"a\d+", field) is not None
    if (field in HEX_ENCODED_FIELDS or is_arg) and re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", raw):
        if is_arg and len(raw) < 16:
            return raw  # SYSCALL a0-a3 are short hex register values, not text
        return bytes.fromhex(raw).replace(b"\x00", b" ").decode("utf-8", "replace")
    return raw


def parse_sample(path: Path) -> tuple[str | None, bool, list[list[dict[str, str]]]]:
    """Return the rule a file names, whether it must match, and its events."""
    rule_name = None
    must_match = True
    events: dict[str, list[dict[str, str]]] = {}
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            expect = EXPECT_HEADER_RE.match(line)
            if expect:
                if expect.group(1) not in ("match", "no-match"):
                    raise ValueError(f"{path.name}:{lineno}: expect must be 'match' or 'no-match'")
                must_match = expect.group(1) == "match"
                continue
            found = RULE_HEADER_RE.search(line)
            if found and rule_name is None:
                rule_name = found.group(1)
            continue
        record = RECORD_RE.match(line)
        if not record:
            raise ValueError(f"{path.name}:{lineno}: not an audit record")
        rec_type, event_id, body = record.groups()
        fields = {k: decode_value(k, v) for k, v in PAIR_RE.findall(body)}
        fields["type"] = rec_type
        events.setdefault(event_id, []).append(fields)
    return rule_name, must_match, list(events.values())


def merge(records: list[dict[str, str]]) -> dict[str, list[str]]:
    doc: dict[str, list[str]] = {}
    for record in records:
        for field, value in record.items():
            if value not in doc.setdefault(field, []):
                doc[field].append(value)
    return doc


def auditd_documents(records: list[dict[str, str]]) -> list[dict[str, list[str]]]:
    paths = [r for r in records if r["type"] == "PATH"]
    others = [r for r in records if r["type"] != "PATH"]
    all_types = sorted({r["type"] for r in records})
    docs = [merge(others + [p]) for p in paths] or [merge(others)]
    for doc in docs:
        doc["type"] = all_types
    return docs


def process_creation_documents(records: list[dict[str, str]]) -> list[dict[str, list[str]]]:
    execve = next((r for r in records if r["type"] == "EXECVE"), None)
    syscall = next((r for r in records if r["type"] == "SYSCALL"), None)
    if execve is None or syscall is None:
        return []
    args = sorted((int(k[1:]), v) for k, v in execve.items() if re.fullmatch(r"a\d+", k))
    doc = {
        "Image": [syscall.get("exe", "")],
        "CommandLine": [" ".join(v for _, v in args)],
        "ProcessId": [syscall.get("pid", "")],
        "ParentProcessId": [syscall.get("ppid", "")],
    }
    cwd = next((r["cwd"] for r in records if r["type"] == "CWD" and "cwd" in r), None)
    if cwd:
        doc["CurrentDirectory"] = [cwd]
    return [doc]


def documents_for(rule: SigmaRule, events: list[list[dict[str, str]]]) -> list[dict[str, list[str]]]:
    if rule.logsource.service == "auditd":
        build = auditd_documents
    elif rule.logsource.category == "process_creation":
        build = process_creation_documents
    else:
        raise Unsupported(f"logsource {rule.logsource} has no replay mapping")
    return [doc for records in events for doc in build(records)]


# ---------------------------------------------------------------- matching ---

def string_regex(value: SigmaString) -> re.Pattern[str]:
    parts = []
    for part in value.s:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part is SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            raise Unsupported(f"placeholder in value {value}")
    flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile("".join(parts), flags)


def value_matches(expected, actual: list[str] | None) -> bool:
    """Compare one Sigma value against every value the event has for a field."""
    if isinstance(expected, SigmaNull):
        return not actual or all(v == "" for v in actual)
    if isinstance(expected, SigmaExists):
        return bool(actual) == bool(expected.exists)
    if actual is None:
        return False
    if isinstance(expected, SigmaString):
        pattern = string_regex(expected)
        return any(pattern.fullmatch(v) for v in actual)
    if isinstance(expected, SigmaNumber):
        return any(v == str(expected.number) for v in actual)
    if isinstance(expected, SigmaRegularExpression):
        pattern = re.compile(str(expected.regexp))
        return any(pattern.search(v) for v in actual)
    raise Unsupported(f"value type {type(expected).__name__}")


def evaluate(node, doc: dict[str, list[str]]) -> bool:
    if isinstance(node, ConditionAND):
        return all(evaluate(arg, doc) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(arg, doc) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], doc)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return value_matches(node.value, doc.get(node.field))
    if isinstance(node, ConditionValueExpression):  # keyword search: any field
        every_value = [v for values in doc.values() for v in values]
        return value_matches(node.value, every_value)
    raise Unsupported(f"condition node {type(node).__name__}")


def leaves(node):
    if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        for arg in node.args:
            yield from leaves(arg)
    else:
        yield node


def explain(node, doc: dict[str, list[str]], depth: int = 0) -> list[str]:
    """Indented trace of a condition tree against one document."""
    pad = "    " * depth
    verdict = "ok  " if evaluate(node, doc) else "FAIL"
    if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        label = {ConditionAND: "all of", ConditionOR: "any of", ConditionNOT: "not"}[type(node)]
        lines = [f"{verdict} {pad}{label}:"]
        for arg in node.args:
            lines += explain(arg, doc, depth + 1)
        return lines
    if isinstance(node, ConditionFieldEqualsValueExpression):
        have = doc.get(node.field)
        seen = "field absent from event" if have is None else "event has " + ", ".join(map(repr, have))
        return [f"{verdict} {pad}{node.field} = {node.value}   ({seen})"]
    return [f"{verdict} {pad}keyword {node.value}"]


def rule_matches(rule: SigmaRule, docs: list[dict[str, list[str]]]) -> tuple[bool, list[str]]:
    """Whether the rule fires on any document, plus a trace explaining why.

    The trace is for the document that fired, or the closest one if none did.
    """
    conditions = [c.parsed for c in rule.detection.parsed_condition]
    for doc in docs:
        if any(evaluate(cond, doc) for cond in conditions):
            return True, [line for cond in conditions for line in explain(cond, doc)]
    if not docs:
        return False, []

    def closeness(doc):
        return sum(evaluate(leaf, doc) for cond in conditions for leaf in leaves(cond))

    best = max(docs, key=closeness)
    return False, [line for cond in conditions for line in explain(cond, best)]


# -------------------------------------------------------------------- main ---

def main() -> int:
    rules = {
        path.name: SigmaRule.from_yaml(path.read_text(encoding="utf-8"))
        for path in sorted(RULES_DIR.rglob("*.yml"))
    }
    sampled: set[str] = set()  # rules proven by a captured must-match sample
    failures = 0
    cases = 0

    event_files = [(p, False) for p in sorted(SAMPLES_DIR.glob("*.log"))]
    event_files += [(p, True) for p in sorted(SYNTHETIC_DIR.glob("*.log"))]

    for sample, synthetic in event_files:
        where = f"{sample.parent.name}/{sample.name}"
        try:
            rule_name, must_match, events = parse_sample(sample)
        except ValueError as err:
            print(f"FAIL  {err}")
            failures += 1
            continue
        if rule_name is None:
            print(f"FAIL  {where}: no 'rule: <file>.yml' header comment")
            failures += 1
            continue
        if rule_name not in rules:
            print(f"FAIL  {where}: names {rule_name}, which is not under rules/")
            failures += 1
            continue
        rule = rules[rule_name]
        try:
            docs = documents_for(rule, events)
            matched, trace = rule_matches(rule, docs)
        except Unsupported as err:
            print(f"FAIL  {rule_name} <- {where}: cannot replay: {err}")
            failures += 1
            continue
        cases += 1
        if not docs:
            # also stops a must-not-fire case passing because the event is unusable
            failures += 1
            print(f"FAIL  {rule_name} <- {where}: holds no event this rule's logsource can use")
        elif matched == must_match:
            if must_match and not synthetic:
                sampled.add(rule_name)
            print(f"{'ok   ' if must_match else 'quiet'} {rule_name} <- {where}")
        else:
            failures += 1
            label = "MISS " if must_match else "FIRED"
            note = "" if must_match else "   (expect: no-match)"
            print(f"{label} {rule_name} <- {where}{note}")
            for line in trace:
                print(f"        {line}")

    for rule_name in sorted(set(rules) - sampled):
        raw_status = rules[rule_name].status
        status = str(getattr(raw_status, "name", raw_status)).lower()
        if status == "experimental":
            print(f"warn  {rule_name}: no captured sample yet (allowed while experimental)")
        else:
            failures += 1
            print(f"FAIL  {rule_name}: status '{status}' but no captured sample it matches in {SAMPLES_DIR.name}/")

    print()
    if failures:
        print(f"{failures} problem(s) across {cases} replayed case(s).")
        return 1
    print(f"All {cases} cases pass: {len(sampled)} rules match a captured sample.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
