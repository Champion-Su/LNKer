"""Offline VirusTotal v3 file-report ingestion; never execute or fetch artifacts."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any

from .semantics import ROLE_PRIORITY, _join_target_path, enrich_analysis
from .taxonomy import enrich_taxonomy


ROLES = (*ROLE_PRIORITY, "unknown")
METHOD = "vt_lnk_info_static_rules_v1"


def _string(value: Any) -> str:
    return value if isinstance(value, str) else ""


def analyze_vt_report(report: Any, *, knowledge: Any = None) -> dict[str, Any]:
    """Return report-derived roles separately from any raw-LNK intrinsic verdict."""
    data = report.get("data") if isinstance(report, dict) else None
    attrs = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attrs, dict):
        return {"status": "unsupported_schema", "primary_role": None, "roles": []}
    sha = _string(attrs.get("sha256")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        sha = None
    md5 = _string(attrs.get("md5")).lower()
    type_tag = _string(attrs.get("type_tag")).lower()
    extension = _string(attrs.get("type_extension")).lower()
    info = attrs.get("lnk_info")
    base = {
        "status": "ok", "sample_sha256": sha, "sample_md5": md5,
        "type_tag": type_tag, "type_extension": extension,
        "last_analysis_date": attrs.get("last_analysis_date"),
        "attribute_keys": sorted(attrs),
        "lnk_info_keys": sorted(info) if isinstance(info, dict) else [],
        "lnk_info_present": isinstance(info, dict) and bool(info),
        "report_context": {
            "last_analysis_stats": attrs.get("last_analysis_stats"),
            "popular_threat_classification": attrs.get("popular_threat_classification"),
            "used_for_role_assignment": False,
        },
        "intrinsic_assessment": {"status": "not_assessed_from_raw_lnk", "score": None},
        "affects_intrinsic_assessment": False,
        "classification_method": METHOD,
        "evidence_scope": "virustotal_report_lnk_info_only",
    }
    is_lnk = type_tag == "lnk" or (not type_tag and (extension == "lnk" or isinstance(info, dict)))
    if not is_lnk:
        return {**base, "status": "non_lnk_report", "primary_role": None, "roles": []}
    if info is not None and not isinstance(info, dict):
        return {**base, "status": "invalid_lnk_info", "primary_role": None, "roles": []}
    info = info or {}
    target = ""
    target_fields = []
    if _string(info.get("local_path")):
        target = info["local_path"]
        target_fields = ["local_path"]
    elif _string(info.get("network_share_name")):
        target = _join_target_path(info["network_share_name"], _string(info.get("common_path")))
        target_fields = [k for k in ("network_share_name", "common_path") if _string(info.get(k))]
    elif _string(info.get("target_path")):
        target = info["target_path"]
        # VT sometimes prepends Shell namespace display text to a Windows path.
        match = re.search(r"(?:[A-Za-z]:\\|\\\\|%[A-Za-z_][A-Za-z_0-9]*%[\\/])", target)
        if match:
            target = target[match.start():]
        target_fields = ["target_path"]
    elif _string(info.get("relative_path")):
        target = info["relative_path"]
        target_fields = ["relative_path"]
    arguments = _string(info.get("command_line_arguments"))
    sources = {"target": [f"data.attributes.lnk_info.{key}" for key in target_fields],
               "arguments": ["data.attributes.lnk_info.command_line_arguments"] if arguments else []}
    # Report projections must not export a raw-LNK risk score.
    projected = {"source": {}, "parse": {"partial": True},
                 "link_info": {"local_base_path": target},
                 "string_data": {"command_line_arguments": arguments}}
    projection_sources = {"link_info.local_base_path": sources["target"],
                          "string_data.command_line_arguments": sources["arguments"]}
    for key in ("name_string", "icon_location", "relative_path", "working_dir"):
        if _string(info.get(key)):
            projected["string_data"][key] = info[key]
            projection_sources[f"string_data.{key}"] = [f"data.attributes.lnk_info.{key}"]
    enrich_analysis(projected)
    enrich_taxonomy(projected)
    taxonomy = projected["taxonomy"]
    taxonomy["scope"] = base["evidence_scope"]
    taxonomy["projection_sources"] = projection_sources
    taxonomy["normalization"]["evidence_scope"] = base["evidence_scope"]
    for feature in taxonomy["features"]:
        feature["report_source_fields"] = sorted({field for projected_field in feature["source_fields"]
                                                 for field in projection_sources.get(projected_field, [])})
        if not feature["report_source_fields"]:
            feature["report_source_fields"] = sources["target"] + sources["arguments"]
    extra = {"taxonomy": taxonomy}
    if knowledge is not None:
        from .knowledge import evaluate_knowledge

        context = evaluate_knowledge(projected, knowledge)
        context["scope"] = base["evidence_scope"]
        context["projection_sources"] = projection_sources
        context["pack_ids"] = [pack["id"] for pack in context.pop("packs")]
        extra["knowledge"] = context
    chain = projected["attack_chain"]
    roles = [chain["primary_role"], *chain["secondary_roles"]]
    evidence = chain["evidence"]
    for item in evidence:
        item["report_source_fields"] = sources["target"] + sources["arguments"]
    return {
        **base, **extra, "primary_role": chain["primary_role"], "roles": roles,
        "target_path": target, "arguments": arguments, "field_sources": sources,
        "target_candidates": {k: info[k] for k in ("local_path", "target_path", "relative_path", "network_share_name", "common_path") if _string(info.get(k))},
        "has_target": bool(target), "has_arguments": bool(arguments),
        "evidence": evidence, "role_assessments": chain["role_assessments"],
        "decoded_layers": projected["canonical"]["decoded_base64"],
        "unknown_reason": ("missing_lnk_info" if not info else "no_role_specific_static_evidence") if chain["primary_role"] == "unknown" else None,
        "limitations": ["report_metadata_only", "no_raw_lnk_verification", "no_execution_observation", "no_av_label_to_role_mapping"],
    }


def _read_report(path: Path, *, knowledge: Any = None) -> dict[str, Any]:
    result = {"report_path": str(path), "report_name": path.name}
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return {**result, "status": "read_error", "primary_role": None, "roles": [],
                "error_type": type(exc).__name__, "errno": exc.errno,
                "winerror": getattr(exc, "winerror", None), "error": str(exc)}
    result.update(report_sha256=hashlib.sha256(raw).hexdigest(), report_bytes=len(raw))
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        return {**result, "status": "invalid_json", "primary_role": None, "roles": [], "error": str(exc)}
    try:
        result.update(analyze_vt_report(obj, knowledge=knowledge))
    except (TypeError, ValueError, KeyError, AttributeError) as exc:
        result.update(status="invalid_report_fields", primary_role=None, roles=[], error=str(exc))
    return result


def _rank(row: dict[str, Any]) -> tuple[int, str]:
    timestamp = row.get("last_analysis_date")
    return (timestamp if isinstance(timestamp, int) else -1, row["report_path"])


def classify_directory(source: Path, output: Path, workers: int = 8, *, knowledge: Any = None) -> dict[str, Any]:
    """Write one ledger row per JSON and separate report and unique-sample totals."""
    source, output = source.resolve(), output.resolve()
    if workers <= 0:
        raise ValueError("workers must be positive")
    if not source.is_dir():
        raise ValueError(f"Report directory does not exist: {source}")
    if output == source or source in output.parents:
        raise ValueError("Output must be outside the source report tree")
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output directory must be empty; existing audit results are preserved")
    paths = sorted(Path(directory) / name for directory, _, names in os.walk(source)
                   for name in names if name.lower().endswith(".json"))
    print(f"Discovered {len(paths)} JSON reports", file=sys.stderr, flush=True)
    output.mkdir(parents=True, exist_ok=True)
    buckets = output / "classes"
    buckets.mkdir()
    started = datetime.now(timezone.utc).isoformat()
    statuses, types, primary, multilabel = Counter(), Counter(), Counter(), Counter()
    fields, attributes, coverage, unknown = Counter(), Counter(), Counter(), Counter()
    taxonomy_counts, knowledge_counts = Counter(), Counter()
    unique: dict[str, dict[str, Any]] = {}
    conflicts: set[str] = set()
    duplicates = 0
    inventory_hash = hashlib.sha256()
    bucket_handles = {}
    columns = ["report_path", "sample_sha256", "type_tag", "status", "primary_role", "roles", "has_target", "has_arguments", "unknown_reason", "rule_ids"]
    try:
        with (output / "classified_reports.jsonl").open("w", encoding="utf-8") as ledger, (output / "classified_reports.csv").open("w", encoding="utf-8-sig", newline="") as csvfile, ThreadPoolExecutor(max_workers=workers) as pool:
            writer = csv.DictWriter(csvfile, fieldnames=columns)
            writer.writeheader()
            # Bound queued reads so large directories do not create one future per file.
            processed = 0
            for start in range(0, len(paths), 512):
                for row in pool.map(partial(_read_report, knowledge=knowledge), paths[start:start + 512]):
                    processed += 1
                    ledger.write(json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n")
                    flat = {key: row.get(key) for key in columns}
                    flat["roles"] = ";".join(row.get("roles", []))
                    flat["rule_ids"] = ";".join(sorted({e["rule_id"] for e in row.get("evidence", [])}))
                    writer.writerow(flat)
                    status = row["status"]
                    statuses[status] += 1
                    types[row.get("type_tag") or "unavailable"] += 1
                    attributes.update(row.get("attribute_keys", []))
                    fields.update(row.get("lnk_info_keys", []))
                    inventory_hash.update((row["report_path"] + "\t" + row.get("report_sha256", status) + "\n").encode("utf-8"))
                    bucket = row["primary_role"] if status == "ok" else status
                    if bucket not in bucket_handles:
                        bucket_handles[bucket] = (buckets / f"{bucket}.txt").open("w", encoding="utf-8")
                    bucket_handles[bucket].write(row["report_path"] + "\n")
                    if status == "ok":
                        taxonomy_counts.update({item["rule_id"] for item in row.get("taxonomy", {}).get("features", [])})
                        knowledge_counts.update({item["rule_id"] for item in row.get("knowledge", {}).get("matched_rules", [])})
                        primary[row["primary_role"]] += 1
                        multilabel.update(row["roles"])
                        for key in ("lnk_info_present", "has_target", "has_arguments"):
                            coverage[key] += bool(row.get(key))
                        if row.get("unknown_reason"):
                            unknown[row["unknown_reason"]] += 1
                    sha = row.get("sample_sha256")
                    if sha:
                        if sha in unique:
                            duplicates += 1
                            if (row["status"], row["primary_role"], row["roles"]) != (unique[sha]["status"], unique[sha]["primary_role"], unique[sha]["roles"]):
                                conflicts.add(sha)
                        if sha not in unique or _rank(row) > _rank(unique[sha]):
                            unique[sha] = {k: row.get(k) for k in ("report_path", "sample_sha256", "type_tag", "status", "primary_role", "roles", "last_analysis_date", "has_target", "has_arguments", "lnk_info_present", "unknown_reason")}
                    elif status == "ok":
                        coverage["lnk_reports_missing_sha256"] += 1
                if processed % 10240 == 0 or processed == len(paths):
                    print(f"VT reports: {processed}/{len(paths)}; statuses={dict(statuses)}", file=sys.stderr, flush=True)
    finally:
        for handle in bucket_handles.values():
            handle.close()
    unique_rows = sorted(unique.values(), key=lambda row: row["sample_sha256"])
    unique_lnk = [row for row in unique_rows if row["status"] == "ok"]
    up = Counter(row["primary_role"] for row in unique_lnk)
    um = Counter(role for row in unique_lnk for role in row["roles"])
    with (output / "unique_samples.jsonl").open("w", encoding="utf-8") as handle:
        for row in unique_rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")
    summary = {
        "schema_version": "1.0", "classification_method": METHOD,
        "source_directory": str(source), "output_directory": str(output),
        "started_at_utc": started, "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "json_files_discovered": len(paths), "status_counts": dict(statuses),
        "type_tag_counts": dict(types), "lnk_report_primary_counts": {r: primary[r] for r in ROLES},
        "lnk_report_multilabel_counts": {r: multilabel[r] for r in ROLES},
        "report_field_coverage": dict(coverage), "lnk_info_key_counts": dict(fields),
        "attribute_key_counts": dict(attributes), "unknown_reason_counts": dict(unknown),
        "unique_sha256_samples": len(unique), "duplicate_sha256_reports": duplicates,
        "duplicate_role_conflicts": sorted(conflicts),
        "deduplication": "greatest last_analysis_date; lexically greatest report_path breaks ties",
        "unique_lnk_samples": len(unique_lnk),
        "unique_lnk_primary_counts": {r: up[r] for r in ROLES},
        "unique_lnk_multilabel_counts": {r: um[r] for r in ROLES},
        "taxonomy_feature_report_counts": dict(sorted(taxonomy_counts.items())),
        "knowledge_rule_report_counts": dict(sorted(knowledge_counts.items())),
        "knowledge": knowledge.summary() if knowledge is not None else None,
        "primary_selection_order": list(ROLE_PRIORITY),
        "inventory_sha256": inventory_hash.hexdigest(),
        "implementation_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path(__file__), Path(__file__).with_name("semantics.py"), Path(__file__).with_name("taxonomy.py"), Path(__file__).with_name("knowledge.py"))},
        "limitations": ["snapshot_of_supplied_directory_only", "read_errors_are_unassessed_not_unknown", "non_lnk_reports_excluded_from_role_denominator", "av_and_sandbox_labels_do_not_define_roles", "metadata_rule_assignments_are_not_accuracy_estimates", "membership_in_187752_paper_corpus_not_verified"],
    }
    assert sum(statuses.values()) == len(paths)
    assert sum(primary.values()) == statuses["ok"]
    assert sum(up.values()) == len(unique_lnk)
    (output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return summary


def run_cli(args: Any) -> int:
    try:
        from .knowledge import load_knowledge

        knowledge = load_knowledge(args.knowledge, include_builtin=not args.no_builtin_knowledge)
        summary = classify_directory(Path(args.directory), Path(args.output_dir), args.workers, knowledge=knowledge)
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}))
        return 2
    print(json.dumps(summary, indent=2, ensure_ascii=True))
    return 1 if any(summary["status_counts"].get(k, 0) for k in ("read_error", "invalid_json", "unsupported_schema", "invalid_report_fields", "invalid_lnk_info")) else 0
