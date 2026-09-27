"""Deterministic grouping of recovered shortcut command structures."""

from __future__ import annotations

import csv
import hashlib
import json
import ntpath
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from .yara_generator import generate_rule_bundle, normalize_command_template, save_rule_bundle, template_hash


SCHEMA_VERSION = "lnker.clusters.v1"
METHODS = ("template", "structural")
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
PATH_RE = re.compile(r'''(?i)(?:[a-z]:[\\/]|\\\\|%[^%]+%[\\/])[^\s"';&|<>]+''')


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def _positive_integer(value: int, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def _source_hash(analysis: dict[str, Any]) -> str:
    source = analysis.get("source") or {}
    value = source.get("sha256", "") if isinstance(source, dict) else ""
    return value.lower() if isinstance(value, str) and SHA256_RE.fullmatch(value) else ""


def _validate_analysis(analysis: Any, location: str = "analysis") -> None:
    if not isinstance(analysis, dict):
        raise ValueError(f"{location}: each analysis must be an object")
    for name in ("source", "canonical", "parse", "attack_chain"):
        value = analysis.get(name)
        if value is not None and not isinstance(value, dict):
            raise ValueError(f"{location}: {name} must be an object or null")
    canonical = analysis.get("canonical") or {}
    if "executables" in canonical and (
        not isinstance(canonical["executables"], list)
        or not all(isinstance(value, str) for value in canonical["executables"])
    ):
        raise ValueError(f"{location}: canonical.executables must be a list of strings")
    if "obfuscation" in canonical and (
        not isinstance(canonical["obfuscation"], list)
        or not all(isinstance(value, dict) and isinstance(value.get("rule_id", ""), str)
                   for value in canonical["obfuscation"])
    ):
        raise ValueError(f"{location}: canonical.obfuscation must be a list of objects with string rule IDs")
    chain = analysis.get("attack_chain") or {}
    if chain.get("primary_role") is not None and not isinstance(chain["primary_role"], str):
        raise ValueError(f"{location}: attack_chain.primary_role must be a string or null")
    if "secondary_roles" in chain and (
        not isinstance(chain["secondary_roles"], list)
        or not all(isinstance(value, str) for value in chain["secondary_roles"])
    ):
        raise ValueError(f"{location}: attack_chain.secondary_roles must be a list of strings")


def _prepare(analyses: Iterable[dict[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]], int]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    invalid: dict[str, int] = defaultdict(int)
    count = 0
    for analysis in analyses:
        _validate_analysis(analysis)
        count += 1
        sha256 = _source_hash(analysis)
        if sha256:
            grouped[sha256].append(analysis)
        else:
            invalid[_digest(analysis)] += 1
    skipped = [
        {"analysis_sha256": key, "record_count": invalid[key], "reason": "missing_valid_source_sha256"}
        for key in sorted(invalid)
    ]
    return dict(grouped), skipped, count


def _consistent_member(records: list[dict[str, Any]]) -> dict[str, Any] | None:
    signatures = {
        _digest({"canonical": item.get("canonical"), "attack_chain": item.get("attack_chain"),
                 "recognized_lnk": (item.get("parse") or {}).get("recognized_lnk")})
        for item in records
    }
    return min(records, key=_json) if len(signatures) == 1 else None


def _path_kind(target: str) -> str:
    if target.startswith("\\\\"):
        return "unc"
    if re.match(r"^[A-Za-z]:[\\/]", target):
        return "drive_absolute"
    if re.match(r"^%[^%]+%", target):
        return "environment"
    return "relative"


def _path_placeholder(match: re.Match[str]) -> str:
    extension = ntpath.splitext(match.group(0))[1].lower()
    return "<path" + (":" + extension if re.fullmatch(r"\.[a-z0-9]{1,8}", extension) else "") + ">"


def _fingerprint(analysis: dict[str, Any], method: str) -> tuple[dict[str, Any] | None, str | None]:
    if (analysis.get("parse") or {}).get("recognized_lnk") is False:
        return None, "not_recognized_lnk"
    canonical = analysis.get("canonical") or {}
    if not isinstance(canonical, dict):
        return None, "missing_canonical_fields"
    command = canonical.get("combined_command", "")
    if not isinstance(command, str) or not command.strip():
        return None, "empty_command"
    if method == "template":
        return {"command_template": normalize_command_template(command)}, None
    target = canonical.get("target_path", "")
    arguments = canonical.get("arguments_raw")
    if not isinstance(target, str) or not target.strip() or not isinstance(arguments, str):
        return None, "missing_target_or_arguments"
    target = target.strip().strip('"')
    argument_template = normalize_command_template(PATH_RE.sub(_path_placeholder, arguments))
    return {
        "target_basename": ntpath.basename(target.replace("/", "\\")).casefold(),
        "target_path_kind": _path_kind(target),
        "argument_structure": argument_template,
    }, None


def cluster_analyses(
    analyses: Iterable[dict[str, Any]],
    *,
    method: str = "template",
    min_cluster_size: int = 2,
    benign_sha256: Iterable[str] = (),
) -> dict[str, Any]:
    """Group unique source hashes by an exact normalized fingerprint.

    Benign hashes must come from an independent reference set. Detector scores,
    AV labels and cluster membership are not ground-truth labels.
    """
    if method not in METHODS:
        raise ValueError(f"method must be one of {METHODS}")
    _positive_integer(min_cluster_size, "min_cluster_size")
    benign = set()
    for value in benign_sha256:
        if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
            raise ValueError("benign_sha256 contains an invalid SHA-256")
        benign.add(value.lower())
    records, skipped, input_count = _prepare(analyses)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    evidence: dict[str, dict[str, Any]] = {}
    unassigned = []
    eligible = 0
    conflicts = 0
    for sha256, versions in sorted(records.items()):
        analysis = _consistent_member(versions)
        if analysis is None:
            conflicts += 1
            unassigned.append({"sha256": sha256, "reason": "conflicting_duplicate_analysis", "record_count": len(versions)})
            continue
        fingerprint, reason = _fingerprint(analysis, method)
        if reason:
            unassigned.append({"sha256": sha256, "reason": reason})
            continue
        eligible += 1
        fingerprint_sha256 = _digest({"schema_version": SCHEMA_VERSION, "method": method, "evidence": fingerprint})
        evidence[fingerprint_sha256] = fingerprint
        paths = sorted({str(item["source"]["path"]) for item in versions if item["source"].get("path")})
        groups[fingerprint_sha256].append({
            "sha256": sha256,
            "paths": paths,
            "template_sha256": template_hash(analysis),
            "known_benign": sha256 in benign,
        })
    clusters = []
    for fingerprint_sha256, members in sorted(groups.items()):
        if len(members) < min_cluster_size:
            unassigned.extend({"sha256": member["sha256"], "reason": "below_min_cluster_size",
                               "fingerprint_sha256": fingerprint_sha256} for member in members)
            continue
        benign_count = sum(member["known_benign"] for member in members)
        templates = sorted({member["template_sha256"] for member in members})
        clusters.append({
            "cluster_id": f"LNKER_{method}_{fingerprint_sha256}",
            "method": method,
            "fingerprint_sha256": fingerprint_sha256,
            "sample_count": len(members),
            "support_denominator": eligible,
            "support_rate": round(len(members) / eligible, 8),
            "evidence": evidence[fingerprint_sha256],
            "template_count": len(templates),
            "training_template_sha256": templates,
            "known_benign_count": benign_count,
            "rule_candidate_eligible": len(members) >= 2 and benign_count == 0,
            "attribution": "not_established",
            "members": members,
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "parameters": {"method": method, "min_cluster_size": min_cluster_size},
        "summary": {
            "input_records": input_count,
            "unique_hashed_samples": len(records),
            "duplicate_records": sum(len(items) - 1 for items in records.values()),
            "invalid_identity_records": sum(item["record_count"] for item in skipped),
            "conflicting_hashed_samples": conflicts,
            "eligible_samples": eligible,
            "clustered_samples": sum(item["sample_count"] for item in clusters),
            "unassigned_samples": len(unassigned),
            "cluster_count": len(clusters),
        },
        "clusters": clusters,
        "unassigned": sorted(unassigned, key=lambda item: item["sha256"]),
        "skipped_records": skipped,
        "limitations": [
            "Fingerprint equality is not malware-family, campaign, or generator attribution.",
            "Normalization is lexical; equal fingerprints do not establish equivalent runtime behavior.",
            "Grouping does not label an unmarked sample as malicious or benign.",
            "Keep normalized templates together in held-out evaluation, including across structural clusters.",
        ],
    }


def save_cluster_report(report: dict[str, Any], output_dir: str | Path) -> dict[str, str]:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    report_path = directory / "clusters.json"
    members_path = directory / "cluster_members.csv"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with members_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["cluster_id", "sha256", "template_sha256", "known_benign"])
        writer.writeheader()
        for cluster in report["clusters"]:
            for member in cluster["members"]:
                writer.writerow({"cluster_id": cluster["cluster_id"], **{name: member[name] for name in ("sha256", "template_sha256", "known_benign")}})
    return {"report": str(report_path), "members": str(members_path)}


def load_analysis_inputs(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    """Read analysis JSON or JSONL; reject malformed records with their location."""
    analyses = []
    for value in paths:
        path = Path(value)
        with path.open(encoding="utf-8-sig") as handle:
            if path.suffix.lower() == ".jsonl":
                payloads = []
                for line_number, line in enumerate(handle, 1):
                    if not line.strip():
                        continue
                    try:
                        payloads.append((json.loads(line), f"{path}:{line_number}"))
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"{path}:{line_number}: {exc.msg}") from exc
            else:
                try:
                    payloads = [(json.load(handle), str(path))]
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{exc.lineno}: {exc.msg}") from exc
        for payload, location in payloads:
            items = payload.get("results", [payload]) if isinstance(payload, dict) else payload
            if not isinstance(items, list) or not all(isinstance(item, dict) and isinstance(item.get("canonical"), dict) for item in items):
                raise ValueError(f"{location}: expected LNKer analysis objects containing canonical fields")
            for item in items:
                _validate_analysis(item, location)
            analyses.extend(items)
    return analyses


def generate_cluster_rules(
    analyses: Iterable[dict[str, Any]],
    clusters: dict[str, Any] | list[dict[str, Any]],
    output_dir: str | Path,
    *,
    min_support_rate: float = 0.6,
    min_feature_matches: int = 2,
    allow_singleton: bool = False,
) -> dict[str, Any]:
    """Emit unvalidated candidate rules bound to the supplied cluster members."""
    if not isinstance(min_support_rate, (int, float)) or isinstance(min_support_rate, bool) or not 0 < min_support_rate <= 1:
        raise ValueError("min_support_rate must be in (0, 1]")
    _positive_integer(min_feature_matches, "min_feature_matches")
    records, _, _ = _prepare(analyses)
    available = {sha256: _consistent_member(items) for sha256, items in records.items()}
    selected = clusters["clusters"] if isinstance(clusters, dict) else clusters
    prepared = []
    skipped = []
    for cluster in sorted(selected, key=lambda item: item["cluster_id"]):
        cluster_id = cluster["cluster_id"]
        method = cluster["method"]
        if method not in METHODS:
            raise ValueError(f"{cluster_id}: unsupported clustering method")
        members = cluster["members"]
        hashes = [item["sha256"] for item in members]
        if len(set(hashes)) != len(hashes) or len(hashes) != cluster["sample_count"] or not hashes:
            raise ValueError(f"{cluster_id}: inconsistent cluster membership")
        samples = []
        for member in members:
            analysis = available.get(member["sha256"])
            if analysis is None:
                raise ValueError(f"{cluster_id}: missing or conflicting analysis for {member['sha256']}")
            fingerprint, reason = _fingerprint(analysis, method)
            actual = _digest({"schema_version": SCHEMA_VERSION, "method": method, "evidence": fingerprint})
            if reason or actual != cluster["fingerprint_sha256"] or template_hash(analysis) != member["template_sha256"]:
                raise ValueError(f"{cluster_id}: analysis no longer matches cluster fingerprint")
            samples.append(analysis)
        if cluster.get("known_benign_count", 0) or any(item.get("known_benign") for item in members):
            skipped.append({"cluster_id": cluster_id, "reason": "contains_known_benign_member"})
        elif len(samples) == 1 and not allow_singleton:
            skipped.append({"cluster_id": cluster_id, "reason": "singleton"})
        else:
            bundle = generate_rule_bundle(samples, rule_id=cluster_id, min_support_rate=min_support_rate,
                                          min_feature_matches=min_feature_matches, allow_singleton=allow_singleton)
            prepared.append((cluster_id, bundle))
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    emitted = [{"cluster_id": cluster_id, "quality_status": "candidate_only", "sample_count": bundle.sample_count,
                "paths": save_rule_bundle(bundle, directory), "warnings": bundle.warnings}
               for cluster_id, bundle in prepared]
    manifest = {
        "schema_version": "lnker.cluster_rules.v1", "quality_status": "candidate_only",
        "generated_count": len(emitted), "rules": emitted, "skipped": skipped,
        "note": "Generation is not validation. Use grouped held-out positives, benign controls, and real-engine scans before deployment.",
    }
    (directory / "cluster_rules.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest
