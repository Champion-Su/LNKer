from __future__ import annotations

import hashlib
import json
import math
import random
import re
import shutil
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable


HEADER_HEX = "4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46"
TOKEN_RE = re.compile(r"(?i)[a-z][a-z0-9_.-]{2,}")
GUID_RE = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
LONG_RANDOM_RE = re.compile(r"(?i)\b(?:[0-9a-f]{16,}|[a-z0-9+/]{32,}={0,2})\b")
URL_RE = re.compile(
    r'''(?i)(?P<quote>["'])https?://[^\s"']+(?P=quote)|\bhttps?://(?:(?!&&)[^\s"'|;<>])+'''
)
NUMBER_RE = re.compile(r"\b\d{2,}\b")

STOPWORDS = {
    "windows", "system32", "program", "files", "users", "appdata", "temp", "start", "exit",
    "http", "https", "true", "false", "localhost", "desktop", "documents", "settings",
}
STABLE_PROGRAMS = {
    "cmd.exe", "powershell.exe", "powershell", "pwsh.exe", "mshta.exe", "mshta", "rundll32.exe",
    "rundll32", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe",
    "msiexec.exe", "forfiles.exe", "pcalua.exe", "control.exe",
}


@dataclass
class RuleFeature:
    value: str
    support: int
    support_rate: float
    kind: str = "text"


@dataclass
class RuleBundle:
    rule_id: str
    scope: str
    quality_status: str
    sample_count: int
    min_support_rate: float
    min_feature_matches: int
    features: list[RuleFeature]
    portable_raw: str
    yarax_structured: str
    source_sha256: list[str]
    training_template_sha256: list[str] = field(default_factory=list)
    portable_source_sha256: str = ""
    yarax_source_sha256: str = ""
    warnings: list[str] = field(default_factory=list)
    quality: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        return result


def normalize_command_template(command: str) -> str:
    value = command.lower()
    # A quote immediately enclosing a URL makes separators literal; an outer
    # interpreter-command quote does not establish that same URL boundary.
    value = URL_RE.sub(lambda match: (match.group("quote") or "") + "<url>" + (match.group("quote") or ""), value)
    value = GUID_RE.sub("<guid>", value)
    value = LONG_RANDOM_RE.sub("<blob>", value)
    value = NUMBER_RE.sub("<n>", value)
    value = re.sub(r"%[^%]+%", "%env%", value)
    value = re.sub(r"[ \t\r\n]+", " ", value).strip()
    return value


def rule_source_sha256(source: str) -> str:
    """Hash rule text after platform-independent newline normalization."""
    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def corpus_sha256_from_hashes(hashes: Iterable[str]) -> str:
    """Bind an evaluation corpus by its sorted, unique source SHA-256 values."""
    normalized = sorted({value.lower() for value in hashes if re.fullmatch(r"[0-9a-fA-F]{64}", value or "")})
    return hashlib.sha256(("\n".join(normalized) + ("\n" if normalized else "")).encode("ascii")).hexdigest()


def analysis_corpus_sha256(analyses: Iterable[dict[str, Any]]) -> str:
    return corpus_sha256_from_hashes(
        str((analysis.get("source") or {}).get("sha256") or "") for analysis in analyses
    )


def template_hash(analysis: dict[str, Any]) -> str:
    command = (analysis.get("canonical") or {}).get("combined_command", "")
    return hashlib.sha256(normalize_command_template(command).encode("utf-8")).hexdigest()


def grouped_split(
    analyses: list[dict[str, Any]],
    *,
    seed: int = 20260719,
    train_ratio: float = 0.6,
    validation_ratio: float = 0.2,
) -> dict[str, list[dict[str, Any]]]:
    """Split by normalized command template to prevent near-duplicate leakage."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for analysis in analyses:
        groups[template_hash(analysis)].append(analysis)
    keys = sorted(groups)
    random.Random(seed).shuffle(keys)
    total = sum(len(groups[key]) for key in keys)
    targets = {"train": total * train_ratio, "validation": total * validation_ratio}
    splits = {"train": [], "validation": [], "test": []}
    for key in keys:
        if len(splits["train"]) < targets["train"]:
            destination = "train"
        elif len(splits["validation"]) < targets["validation"]:
            destination = "validation"
        else:
            destination = "test"
        splits[destination].extend(groups[key])
    return splits


def _candidate_tokens(analysis: dict[str, Any]) -> set[str]:
    canonical = analysis.get("canonical") or {}
    command = normalize_command_template(canonical.get("combined_command", ""))
    values = set()
    for token in TOKEN_RE.findall(command):
        token = token.lower()
        if token in STOPWORDS or token.startswith("<") or len(token) > 48:
            continue
        if token in STABLE_PROGRAMS or "." in token or len(token) >= 5:
            values.add(token)
    for program in canonical.get("executables", []):
        if program.lower() in STABLE_PROGRAMS:
            values.add(program.lower())
    for indicator in canonical.get("obfuscation", []):
        rule_id = indicator.get("rule_id", "")
        if rule_id:
            values.add(f"feature:{rule_id.lower()}")
    roles = (analysis.get("attack_chain") or {}).get("secondary_roles", [])
    primary = (analysis.get("attack_chain") or {}).get("primary_role")
    for role in ([primary] if primary else []) + list(roles):
        values.add(f"role:{role}")
    return values


def _yara_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")


def _safe_rule_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", value).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = "LNKER_" + cleaned
    return cleaned[:96]


def generate_rule_bundle(
    analyses: list[dict[str, Any]],
    *,
    rule_id: str,
    min_support_rate: float = 0.6,
    min_feature_matches: int = 2,
    allow_singleton: bool = False,
) -> RuleBundle:
    if not analyses:
        raise ValueError("at least one analysis is required")
    if len(analyses) == 1 and not allow_singleton:
        raise ValueError("single-sample rules are overfit by definition; pass allow_singleton=True to emit an unvalidated IOC rule")
    if (not isinstance(min_support_rate, (int, float)) or isinstance(min_support_rate, bool)
            or not 0 < min_support_rate <= 1 or not math.isfinite(min_support_rate)):
        raise ValueError("min_support_rate must be in (0, 1]")
    if not isinstance(min_feature_matches, int) or isinstance(min_feature_matches, bool) or min_feature_matches < 1:
        raise ValueError("min_feature_matches must be a positive integer")

    counts = Counter(token for analysis in analyses for token in _candidate_tokens(analysis))
    minimum = max(1, math.ceil(len(analyses) * min_support_rate))
    features = [
        RuleFeature(value, support, round(support / len(analyses), 4), "semantic" if value.startswith(("role:", "feature:")) else "text")
        for value, support in counts.items()
        if support >= minimum
    ]
    features.sort(key=lambda item: (-item.support_rate, item.kind != "text", item.value))
    text_features = [feature for feature in features if feature.kind == "text"]
    warnings = []
    scope = "sample_specific" if len(analyses) == 1 else "cluster_variant"
    quality_status = "unvalidated"
    if len(text_features) < min_feature_matches:
        warnings.append("Too few stable text features; the generated rule is candidate-only and should not be deployed.")
        min_feature_matches = max(1, len(text_features))

    safe_id = _safe_rule_id(rule_id)
    meta_scope = scope
    strings = ["        $lnk_header = { " + HEADER_HEX + " }"]
    for index, feature in enumerate(text_features, 1):
        strings.append(f'        $f{index} = "{_yara_escape(feature.value)}" ascii wide nocase')
    feature_condition = f"{min_feature_matches} of ($f*)" if text_features else "false"
    portable = "\n".join(
        [
            f"rule {safe_id} : LNKer candidate",
            "{",
            "    meta:",
            '        generator = "LNKer 2.0"',
            f'        scope = "{meta_scope}"',
            '        quality_status = "unvalidated"',
            f"        source_samples = {len(analyses)}",
            "        generated_from_cluster_features = true",
            "    strings:",
            *strings,
            "    condition:",
            f"        $lnk_header at 0 and {feature_condition}",
            "}",
            "",
        ]
    )

    structured_conditions = []
    for feature in text_features:
        escaped = _yara_escape(feature.value)
        structured_conditions.append(
            f'(lnk.cmd_line_args icontains "{escaped}" or lnk.local_base_path icontains "{escaped}" or lnk.relative_path icontains "{escaped}")'
        )
    if structured_conditions:
        yarax_condition = (
            f"{min_feature_matches} of (\n                "
            + ",\n                ".join(structured_conditions)
            + "\n            )"
        )
    else:
        yarax_condition = "false"
    yarax = "\n".join(
        [
            'import "lnk"',
            "",
            f"rule {safe_id}_YARAX : LNKer candidate",
            "{",
            "    meta:",
            '        generator = "LNKer 2.0"',
            f'        scope = "{meta_scope}"',
            '        quality_status = "unvalidated"',
            "    condition:",
            "        lnk.is_lnk and (",
            "            " + yarax_condition,
            "        )",
            "}",
            "",
        ]
    )
    source_hashes = sorted(
        analysis.get("source", {}).get("sha256", "") for analysis in analyses if analysis.get("source", {}).get("sha256")
    )
    return RuleBundle(
        rule_id=safe_id,
        scope=scope,
        quality_status=quality_status,
        sample_count=len(analyses),
        min_support_rate=min_support_rate,
        min_feature_matches=min_feature_matches,
        features=features,
        portable_raw=portable,
        yarax_structured=yarax,
        source_sha256=source_hashes,
        training_template_sha256=sorted({template_hash(analysis) for analysis in analyses}),
        portable_source_sha256=rule_source_sha256(portable),
        yarax_source_sha256=rule_source_sha256(yarax),
        warnings=warnings,
    )


def _profile_matches(bundle: RuleBundle, analysis: dict[str, Any]) -> bool:
    present = _candidate_tokens(analysis)
    stable = [feature.value for feature in bundle.features if feature.kind == "text"]
    return sum(value in present for value in stable) >= bundle.min_feature_matches


def evaluate_rule_bundle(
    bundle: RuleBundle,
    positives: list[dict[str, Any]],
    benign_negatives: list[dict[str, Any]],
    out_cluster_negatives: list[dict[str, Any]] | None = None,
    *,
    min_tpr: float = 0.8,
    max_benign_fpr: float = 0.001,
    engine_validation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out_cluster_negatives = out_cluster_negatives or []
    tp = sum(_profile_matches(bundle, item) for item in positives)
    fn = len(positives) - tp
    benign_fp = sum(_profile_matches(bundle, item) for item in benign_negatives)
    out_fp = sum(_profile_matches(bundle, item) for item in out_cluster_negatives)
    tpr = tp / len(positives) if positives else 0.0
    benign_fpr = benign_fp / len(benign_negatives) if benign_negatives else None
    out_rate = out_fp / len(out_cluster_negatives) if out_cluster_negatives else None
    precision_denominator = tp + benign_fp + out_fp
    precision = tp / precision_denominator if precision_denominator else 0.0
    f1 = 2 * precision * tpr / (precision + tpr) if precision + tpr else 0.0
    zero_fp_upper_95 = 3 / len(benign_negatives) if benign_negatives and benign_fp == 0 else None
    sufficient_size = len(positives) >= 20 and len(benign_negatives) >= 1000
    positive_templates = {template_hash(item) for item in positives}
    grouped_no_leakage = bool(
        bundle.training_template_sha256
        and set(bundle.training_template_sha256).isdisjoint(positive_templates)
    )
    expected_binding = {
        "rule_source_sha256": rule_source_sha256(bundle.portable_raw),
        "training_corpus_sha256": corpus_sha256_from_hashes(bundle.source_sha256),
        "positive_corpus_sha256": analysis_corpus_sha256(positives),
        "benign_corpus_sha256": analysis_corpus_sha256(benign_negatives),
        "out_cluster_corpus_sha256": analysis_corpus_sha256(out_cluster_negatives),
    }
    engine_metrics = None
    if engine_validation:
        candidate = engine_validation.get("engine_validation", engine_validation)
        if isinstance(candidate, dict):
            engine_metrics = candidate
    binding_checks = {
        key: bool(engine_metrics and engine_metrics.get(key) == expected)
        for key, expected in expected_binding.items()
    }
    binding_checks["scan_error_count"] = bool(engine_metrics and engine_metrics.get("scan_error_count") == 0)
    binding_checks["engine_identity"] = bool(
        engine_metrics and engine_metrics.get("engine_backend") and engine_metrics.get("engine_backend_version")
    )
    binding_checks["local_grouped_no_leakage"] = grouped_no_leakage
    binding_passed = all(binding_checks.values())
    profile_passed = bool(
        positives
        and benign_negatives
        and tpr >= min_tpr
        and benign_fpr is not None
        and benign_fpr <= max_benign_fpr
        and sufficient_size
    )
    engine_passed = bool(
        engine_metrics
        and engine_metrics.get("compiled") is True
        and engine_metrics.get("grouped_no_leakage") is True
        and binding_passed
        and engine_metrics.get("positive_test_samples") == len(positives)
        and engine_metrics.get("benign_test_samples") == len(benign_negatives)
        and engine_metrics.get("out_cluster_test_samples") == len(out_cluster_negatives)
        and engine_metrics.get("positive_test_samples", 0) >= 20
        and engine_metrics.get("benign_test_samples", 0) >= 1000
        and engine_metrics.get("heldout_tpr", 0.0) >= min_tpr
        and engine_metrics.get("benign_fpr", 1.0) <= max_benign_fpr
    )
    passed = profile_passed and engine_passed
    quality = {
        "quality_status": "validated" if passed else "candidate_only",
        "positive_test_samples": len(positives),
        "benign_test_samples": len(benign_negatives),
        "out_cluster_test_samples": len(out_cluster_negatives),
        "tp": tp,
        "fn": fn,
        "benign_fp": benign_fp,
        "out_cluster_fp": out_fp,
        "heldout_tpr": round(tpr, 6),
        "precision": round(precision, 6),
        "f1": round(f1, 6),
        "benign_fpr": round(benign_fpr, 8) if benign_fpr is not None else None,
        "zero_fp_95pct_upper_bound": round(zero_fp_upper_95, 8) if zero_fp_upper_95 is not None else None,
        "out_cluster_match_rate": round(out_rate, 6) if out_rate is not None else None,
        "thresholds": {"min_tpr": min_tpr, "max_benign_fpr": max_benign_fpr},
        "minimum_evaluation_size_met": sufficient_size,
        "profile_gate_passed": profile_passed,
        "engine_gate_passed": engine_passed,
        "engine_validation": engine_metrics,
        "engine_binding": {
            "passed": binding_passed,
            "checks": binding_checks,
            "expected": expected_binding,
        },
        "note": (
            "A feature-profile pass alone cannot validate a YARA rule. Validation also requires real-engine compilation "
            "and grouped held-out scans bound to the exact rule, split, and corpora, with zero scan errors, meeting "
            "the same sample-size, TPR, and benign-FPR gates."
        ),
    }
    bundle.quality_status = quality["quality_status"]
    bundle.quality = quality
    return quality


def compile_portable_rule(source: str) -> dict[str, Any]:
    """Compile with yara-python or yara CLI when installed; never silently claim validation."""
    try:
        import yara  # type: ignore
    except ImportError:
        yara = None
    if yara is not None:
        try:
            yara.compile(source=source, error_on_warning=True)
            return {"compiled": True, "backend": "yara-python", "error": None}
        except Exception as exc:  # pragma: no cover - optional backend
            return {"compiled": False, "backend": "yara-python", "error": f"{type(exc).__name__}: {exc}"}
    executable = shutil.which("yarac")
    if not executable:
        return {"compiled": False, "backend": None, "error": "No YARA compiler is installed"}
    return {"compiled": False, "backend": "yarac", "error": "Use CLI validation with an explicit output path"}


def save_rule_bundle(bundle: RuleBundle, output_dir: str | Path) -> dict[str, str]:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    portable = directory / f"{bundle.rule_id}.yar"
    structured = directory / f"{bundle.rule_id}.yarax"
    metadata = directory / f"{bundle.rule_id}.quality.json"
    portable.write_text(bundle.portable_raw, encoding="utf-8")
    structured.write_text(bundle.yarax_structured, encoding="utf-8")
    metadata.write_text(json.dumps(bundle.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return {"portable_raw": str(portable), "yarax_structured": str(structured), "metadata": str(metadata)}


def load_analyses(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for path in paths:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(payload, list):
            values.extend(item for item in payload if isinstance(item, dict))
        elif isinstance(payload, dict) and isinstance(payload.get("results"), list):
            values.extend(item for item in payload["results"] if isinstance(item, dict))
        elif isinstance(payload, dict):
            values.append(payload)
    return values
