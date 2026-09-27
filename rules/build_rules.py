"""Render and check the two hunting libraries from their reviewed catalog."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


DIRECTORY = Path(__file__).resolve().parent
HEADER = "4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46"
FIELDS = {
    "target": ("lnk.local_base_path", "lnk.relative_path"),
    "arguments": ("lnk.cmd_line_args",),
    "command": ("lnk.local_base_path", "lnk.relative_path", "lnk.cmd_line_args"),
    "icon": ("lnk.icon_location",),
    "description": ("lnk.name",),
}


def quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def load_catalog(path: Path = DIRECTORY / "catalog.json") -> dict:
    catalog = json.loads(path.read_text(encoding="utf-8"))
    if catalog.get("schema_version") != 1 or catalog.get("quality_status") != "candidate_only":
        raise ValueError("Unsupported catalog schema or quality status")
    rules = catalog.get("rules")
    if not isinstance(rules, list) or not rules or len(rules) != catalog.get("rule_count"):
        raise ValueError("Catalog rule count is inconsistent")
    seen = set()
    for rule in rules:
        identifier = rule.get("id", "")
        if not re.fullmatch(r"LNKer_LNK_[A-Za-z0-9_]{1,100}", identifier) or identifier in seen:
            raise ValueError(f"Invalid or duplicate rule identifier: {identifier}")
        seen.add(identifier)
        if rule.get("category") not in {"retrieval", "handoff", "staging", "persistence", "evasion", "deception"}:
            raise ValueError(f"{identifier}: invalid category")
        if not isinstance(rule.get("description"), str) or not rule["description"]:
            raise ValueError(f"{identifier}: missing rationale")
        if not rule.get("references") or not all(isinstance(value, str) and value.startswith("https://") for value in rule["references"]):
            raise ValueError(f"{identifier}: HTTPS references are required")
        if not rule.get("techniques") or not all(re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", value) for value in rule["techniques"]):
            raise ValueError(f"{identifier}: invalid technique reference")
        groups = rule.get("groups")
        if not isinstance(groups, list) or len(groups) < 2:
            raise ValueError(f"{identifier}: at least two evidence groups are required")
        for group in groups:
            if group.get("scope") not in FIELDS or not isinstance(group.get("any"), list) or not group["any"]:
                raise ValueError(f"{identifier}: invalid evidence group")
            if any(not isinstance(value, str) or not value or not value.isascii() or any(ord(char) < 32 for char in value) for value in group["any"]):
                raise ValueError(f"{identifier}: patterns must be nonempty printable ASCII strings")
        if "raw_guard" in rule:
            guard = rule["raw_guard"]
            expression = guard.get("regex") if isinstance(guard, dict) else None
            if not isinstance(expression, str) or not expression or not expression.isascii() or "/" in expression or "\n" in expression or not guard.get("reason"):
                raise ValueError(f"{identifier}: invalid bounded raw argument guard")
        fixtures = [rule.get("positive"), *rule.get("negatives", [])]
        if len(fixtures) < 3 or any(not isinstance(item, dict) or not all(isinstance(item.get(key), str) for key in ("target", "arguments")) for item in fixtures):
            raise ValueError(f"{identifier}: one positive and at least two complete negative fixtures are required")
    return catalog


def render(catalog: dict, *, structured: bool) -> str:
    blocks = ['import "lnk"\n'] if structured else []
    for rule in catalog["rules"]:
        identifier = rule["id"].replace("LNKer_", "LNKerX_", 1) if structured else rule["id"]
        lines = [f"rule {identifier} : lnker lnk hunting {rule['category']}", "{", "    meta:"]
        metadata = {
            "catalog_version": catalog["version"], "catalog_rule_id": rule["id"],
            "quality_status": "candidate_only", "category": rule["category"],
            "rationale": rule["description"], "attack_candidates": ",".join(rule["techniques"]),
            "references": " ; ".join(rule["references"]),
            "evidence_scope": "parsed_fields" if structured else "whole_file_literal_cooccurrence",
            "boundary": "Review lead only; not a malice verdict or proof of execution",
        }
        lines.extend(f"        {key} = {quoted(value)}" for key, value in metadata.items())
        lines.extend(["    strings:", f"        $lnk_header = {{ {HEADER} }}"])
        conditions = ["filesize >= 76", "filesize <= 268435456", "$lnk_header at 0"]
        if structured:
            conditions.append("lnk.is_lnk")
        for index, group in enumerate(rule["groups"]):
            if structured:
                terms = [f"(defined {field} and {field} icontains {quoted(value)})"
                         for field in FIELDS[group["scope"]] for value in group["any"]]
                conditions.append("(" + " or ".join(terms) + ")")
            else:
                lines.extend(f"        $g{index}_{offset} = {quoted(value)} ascii wide nocase"
                             for offset, value in enumerate(group["any"]))
                conditions.append(f"1 of ($g{index}_*)")
        if not structured and "raw_guard" in rule:
            lines.append(f"        $raw_arg_guard = /{rule['raw_guard']['regex']}/ ascii wide nocase")
            conditions.append("$raw_arg_guard")
        lines.extend(["    condition:", "        " + " and\n        ".join(conditions), "}"])
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify tracked rules without changing files")
    args = parser.parse_args()
    catalog = load_catalog()
    changed = []
    for structured, name in ((False, "lnker_hunting.yar"), (True, "lnker_hunting.yarax")):
        path, expected = DIRECTORY / name, render(catalog, structured=structured)
        actual = path.read_text(encoding="utf-8") if path.exists() else None
        if actual != expected:
            changed.append(name)
            if not args.check:
                path.write_text(expected, encoding="utf-8", newline="\n")
    print(json.dumps({"rules_per_backend": len(catalog["rules"]), "check_only": args.check, "changed_files": changed}))
    return 1 if args.check and changed else 0


if __name__ == "__main__":
    raise SystemExit(main())
