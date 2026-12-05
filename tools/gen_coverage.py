#!/usr/bin/env python3
"""Generate the coverage section of README.md from the rule files.

The README coverage table used to be edited by hand and could drift from the
rules. This rebuilds it from what is actually in the repo:

* rules/<tactic>/*.yml             title, ATT&CK technique tag, status, audit key
* tests/sample-events/*.log        captured events (the `rule:` header names the rule)
* tests/synthetic-events/*.log     hand-edited filter cases

Usage:
    python tools/gen_coverage.py           rewrite the generated blocks in README.md
    python tools/gen_coverage.py --check   exit 1 if README.md is out of date (CI)

Only the text between `<!-- BEGIN GENERATED: name -->` and
`<!-- END GENERATED: name -->` markers is touched.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
README = REPO / "README.md"
RULES_DIR = REPO / "rules"
SAMPLES_DIR = REPO / "tests" / "sample-events"
SYNTHETIC_DIR = REPO / "tests" / "synthetic-events"

# ATT&CK matrix order; tactics not listed here are appended alphabetically
TACTIC_ORDER = ["persistence", "privilege_escalation", "defense_impairment", "credential_access"]

RULE_HEADER_RE = re.compile(r"\brule:\s*(\S+\.yml)")
EXPECT_HEADER_RE = re.compile(r"^#\s*expect:\s*(\S+)", re.M)
TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")


def event_files() -> dict[str, dict[str, int]]:
    """Per rule file name: captured must-match samples, and every other case."""
    counts: dict[str, dict[str, int]] = {}
    for directory, captured_dir in ((SAMPLES_DIR, True), (SYNTHETIC_DIR, False)):
        for path in sorted(directory.glob("*.log")):
            text = path.read_text(encoding="utf-8")
            header = "\n".join(line for line in text.splitlines() if line.startswith("#"))
            named = RULE_HEADER_RE.search(header)
            if not named:
                continue
            expect = EXPECT_HEADER_RE.search(header)
            must_match = expect is None or expect.group(1) == "match"
            entry = counts.setdefault(named.group(1), {"captured": 0, "other": 0})
            entry["captured" if captured_dir and must_match else "other"] += 1
    return counts


def detection_fields(node, field: str) -> list[str]:
    """Every value given for `field` anywhere in a detection block."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key.split("|")[0] == field:
                found += [str(v) for v in (value if isinstance(value, list) else [value])]
            else:
                found += detection_fields(value, field)
    elif isinstance(node, list):
        for item in node:
            found += detection_fields(item, field)
    return found


def data_source(rule: dict) -> str:
    logsource = rule.get("logsource", {})
    if logsource.get("service") == "auditd":
        detection = rule.get("detection", {})
        parts = [f"`{key}`" for key in dict.fromkeys(detection_fields(detection, "key"))]
        if "CONFIG_CHANGE" in detection_fields(detection, "type"):
            parts.insert(0, "kernel `CONFIG_CHANGE` records")
        return "auditd: " + ", ".join(parts)
    if logsource.get("category") == "process_creation":
        return "process creation (`proc_exec`)"
    return ", ".join(f"{k}: {v}" for k, v in logsource.items())


def technique_links(rule: dict) -> str:
    links = []
    for tag in rule.get("tags", []):
        found = TECHNIQUE_TAG_RE.match(tag)
        if found:
            technique = found.group(1).upper()
            links.append(f"[{technique}](https://attack.mitre.org/techniques/{technique.replace('.', '/')}/)")
    return ", ".join(links) or "-"


def proof(counts: dict[str, int] | None) -> str:
    captured = counts["captured"] if counts else 0
    other = counts["other"] if counts else 0
    extra = f", +{other} filter case{'s' if other != 1 else ''}" if other else ""
    if captured:
        return f"captured event{extra}"
    if other:
        return f"logic only ({other} synthetic case{'s' if other != 1 else ''})"
    return "not yet"


def build_blocks() -> dict[str, str]:
    samples = event_files()
    by_tactic: dict[str, list[tuple[Path, dict]]] = {}
    for path in sorted(RULES_DIR.rglob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        by_tactic.setdefault(path.parent.name, []).append((path, rule))

    tactics = [t for t in TACTIC_ORDER if t in by_tactic]
    tactics += sorted(t for t in by_tactic if t not in TACTIC_ORDER)

    lines: list[str] = []
    total = proven = 0
    for tactic in tactics:
        rules = sorted(by_tactic[tactic], key=lambda item: item[1]["title"].lower())
        lines += [f"### {tactic.replace('_', ' ').capitalize()} ({len(rules)})", ""]
        lines += ["| Detection | ATT&CK | Data source | Status | Proof |", "|---|---|---|---|---|"]
        for path, rule in rules:
            counts = samples.get(path.name)
            total += 1
            proven += bool(counts and counts["captured"])
            link = path.relative_to(REPO).as_posix()
            lines.append(
                f"| [{rule['title']}]({link}) | {technique_links(rule)} | {data_source(rule)} "
                f"| {rule.get('status', '-')} | {proof(counts)} |"
            )
        lines.append("")

    cases = len(list(SAMPLES_DIR.glob("*.log"))) + len(list(SYNTHETIC_DIR.glob("*.log")))
    summary = (
        f"**{total} rules** across {len(tactics)} tactics · **{proven}** backed by a lab event "
        f"that CI replays · **{cases}** replay cases on every push"
    )
    return {"coverage": "\n".join(lines).rstrip(), "summary": summary}


def render(readme: str, blocks: dict[str, str]) -> str:
    for name, body in blocks.items():
        pattern = re.compile(
            rf"(<!-- BEGIN GENERATED: {name} -->\n)(?:.*?\n)?(<!-- END GENERATED: {name} -->)", re.S
        )
        if not pattern.search(readme):
            raise SystemExit(f"README.md has no '{name}' generated block markers")
        readme = pattern.sub(lambda m: m.group(1) + body + "\n" + m.group(2), readme)
    return readme


def main() -> int:
    current = README.read_text(encoding="utf-8")  # universal newlines: compares as LF
    updated = render(current, build_blocks())
    if "--check" in sys.argv[1:]:
        if updated != current:
            print("README.md coverage is out of date. Run: python tools/gen_coverage.py")
            return 1
        print("README.md coverage is up to date.")
        return 0
    README.write_text(updated, encoding="utf-8", newline="\n")
    print("README.md coverage regenerated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
