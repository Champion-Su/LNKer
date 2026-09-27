"""Descriptive counts for static analyses, with explicit file and hash denominators."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Iterable

from .semantics import ROLE_PRIORITY


def summarize_analyses(analyses: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(analyses)
    recognized = [row for row in rows if (row.get("parse") or {}).get("recognized_lnk")]
    unique: dict[str, dict[str, Any]] = {}
    conflicts: set[str] = set()
    missing_hashes = 0
    for row in recognized:
        sha = str((row.get("source") or {}).get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            missing_hashes += 1
            continue
        chain = row.get("attack_chain") or {}
        if sha in unique and chain != (unique[sha].get("attack_chain") or {}):
            conflicts.add(sha)
        unique.setdefault(sha, row)

    def role_counts(items: Iterable[dict[str, Any]], *, multilabel: bool = False) -> dict[str, int]:
        counts: Counter[str] = Counter()
        for item in items:
            chain = item.get("attack_chain") or {}
            roles = [chain.get("primary_role") or "unknown"]
            if multilabel:
                roles.extend(chain.get("secondary_roles") or [])
            counts.update(set(roles))
        return {role: counts[role] for role in (*ROLE_PRIORITY, "unknown")}

    consistent_unique = [row for sha, row in unique.items() if sha not in conflicts]
    taxonomy: Counter[str] = Counter()
    knowledge: Counter[str] = Counter()
    for row in recognized:
        taxonomy.update({item["rule_id"] for item in (row.get("taxonomy") or {}).get("features", []) if item.get("rule_id")})
        knowledge.update({item["rule_id"] for item in (row.get("knowledge") or {}).get("matched_rules", []) if item.get("rule_id")})
    return {
        "files_analyzed": len(rows),
        "recognized_lnk_files": len(recognized),
        "unrecognized_files": len(rows) - len(recognized),
        "parse_states": dict(Counter(
            "partial" if (row.get("parse") or {}).get("partial") else
            "recovered" if (row.get("parse") or {}).get("recovered") else
            "complete" if (row.get("parse") or {}).get("complete") else "incomplete"
            for row in recognized
        )),
        "file_primary_role_counts": role_counts(recognized),
        "file_multilabel_role_counts": role_counts(recognized, multilabel=True),
        "unique_lnk_sha256": len(unique),
        "duplicate_lnk_files": len(recognized) - missing_hashes - len(unique),
        "lnk_files_missing_sha256": missing_hashes,
        "conflicting_sha256": sorted(conflicts),
        "unique_role_denominator": len(consistent_unique),
        "unique_primary_role_counts": role_counts(consistent_unique),
        "unique_multilabel_role_counts": role_counts(consistent_unique, multilabel=True),
        "taxonomy_feature_file_counts": dict(sorted(taxonomy.items())),
        "knowledge_rule_file_counts": dict(sorted(knowledge.items())),
        "counting_policy": "roles exclude unrecognized files; unique roles exclude conflicting hashes; multilabel counts overlap",
        "accuracy_estimate": False,
    }
