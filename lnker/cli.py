"""Command-line interface for LNKer 2.x static analysis."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import __version__
from .corpus import summarize_analyses
from .clustering import cluster_analyses, generate_cluster_rules, load_analysis_inputs, save_cluster_report
from .knowledge import load_knowledge
from .parser import analyze_file
from .reporting import render_report
from .yara_generator import (
    RuleBundle,
    RuleFeature,
    compile_portable_rule,
    evaluate_rule_bundle,
    generate_rule_bundle,
    save_rule_bundle,
)
from .yara_scan import YaraScanner, YaraXScanner, not_requested_result


EXIT_OK = 0
EXIT_OPERATIONAL_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_YARA_UNAVAILABLE = 3
EXIT_QUALITY_NOT_MET = 4

CSV_COLUMNS = (
    "source_id",
    "source_name",
    "source_size",
    "source_sha256",
    "recognized_lnk",
    "parse_complete",
    "parse_partial",
    "parse_recovered",
    "anomaly_count",
    "detection_verdict",
    "detection_score",
    "primary_role",
    "secondary_roles",
    "role_confidence",
    "role_evidence",
    "intrinsic_scope",
    "dependency_references",
    "associated_payload_verdict",
    "dependency_affects_intrinsic",
    "target_path",
    "target_path_source",
    "arguments_raw",
    "combined_command",
    "urls",
    "executables",
    "taxonomy_features",
    "invocation_category",
    "knowledge_rules",
    "attack_techniques",
    "yara_status",
    "yara_matches",
    "yarax_status",
    "yarax_matches",
)


def _json_dump(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)


def _public_analysis_report(report: dict[str, Any], input_paths: Iterable[str | None] = ()) -> dict[str, Any]:
    """Hide local sample locations without changing embedded shortcut evidence."""
    public = deepcopy(report)
    replacements = {}

    def path_label(value: str) -> str:
        name = re.split(r"[\\/]", value)[-1]
        return name if name and name.isascii() and name.isprintable() else hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()

    for value in input_paths:
        if value:
            replacements[str(value)] = path_label(str(value))
    records = public.get("results", [public] if "source" in public else [])
    for result in records:
        source = result.get("source") or {}
        path = source.pop("path", None)
        if path:
            source["path_id"] = hashlib.sha256(str(path).encode("utf-8", errors="surrogatepass")).hexdigest()
        identifier = source.get("sha256") or source.get("id") or source.get("path_id") or "sample"
        source["id"] = identifier
        name = str(source.get("name") or "")
        source["name"] = name if name and name.isascii() and name.isprintable() and not re.search(r"[\\/]", name) else identifier
        if path:
            replacements[str(path)] = source["name"]

    for error in public.get("errors", []):
        if isinstance(error, dict) and error.get("path"):
            path = str(error["path"])
            error["path"] = path_label(path)
            replacements[path] = error["path"]

    def clean_error(value: str) -> str:
        for path, label in sorted(replacements.items(), key=lambda item: len(item[0]), reverse=True):
            value = value.replace(path, label).replace(path.replace("\\", "\\\\"), label)
        return value

    def clean_diagnostics(value: Any) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("error"), str):
                value["error"] = clean_error(value["error"])
            if isinstance(value.get("errors"), list):
                value["errors"] = [clean_error(item) if isinstance(item, str) else item for item in value["errors"]]
            for child in value.values():
                clean_diagnostics(child)
        elif isinstance(value, list):
            for child in value:
                clean_diagnostics(child)

    clean_diagnostics(public)
    return public


def _safe_csv_text(value: Any) -> Any:
    """Prevent spreadsheet software from interpreting untrusted text as a formula."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _csv_row(result: dict[str, Any]) -> dict[str, Any]:
    source = _public_analysis_report(result).get("source") or {}
    parse = result.get("parse") or {}
    detection = result.get("detection") or {}
    chain = result.get("attack_chain") or {}
    intrinsic = chain.get("intrinsic_assessment") or {}
    dependency = chain.get("dependency_context") or {}
    canonical = result.get("canonical") or {}
    yara_result = result.get("yara") or not_requested_result()
    yarax_result = result.get("yara_x") or not_requested_result()
    return {
        "source_id": source.get("id"),
        "source_name": source.get("name"),
        "source_size": source.get("size"),
        "source_sha256": source.get("sha256"),
        "recognized_lnk": parse.get("recognized_lnk"),
        "parse_complete": parse.get("complete"),
        "parse_partial": parse.get("partial"),
        "parse_recovered": parse.get("recovered"),
        "anomaly_count": len(result.get("anomalies") or []),
        "detection_verdict": detection.get("verdict"),
        "detection_score": detection.get("score"),
        "primary_role": chain.get("primary_role"),
        "secondary_roles": chain.get("secondary_roles") or [],
        "role_confidence": chain.get("confidence"),
        "role_evidence": [item.get("rule_id") for item in chain.get("evidence") or []],
        "intrinsic_scope": intrinsic.get("scope"),
        "dependency_references": dependency.get("references") or [],
        "associated_payload_verdict": dependency.get("associated_payload_verdict"),
        "dependency_affects_intrinsic": dependency.get("affects_intrinsic_assessment"),
        "target_path": canonical.get("target_path"),
        "target_path_source": canonical.get("target_path_source"),
        "arguments_raw": canonical.get("arguments_raw"),
        "combined_command": canonical.get("combined_command"),
        "urls": canonical.get("urls") or [],
        "executables": canonical.get("executables") or [],
        "taxonomy_features": sorted({item["rule_id"] for item in (result.get("taxonomy") or {}).get("features", [])}),
        "invocation_category": ((result.get("taxonomy") or {}).get("invocation") or {}).get("category"),
        "knowledge_rules": [item.get("rule_id") for item in (result.get("knowledge") or {}).get("matched_rules", [])],
        "attack_techniques": [item.get("id") for item in (result.get("knowledge") or {}).get("technique_candidates", [])],
        "yara_status": yara_result.get("status"),
        "yara_matches": [match.get("rule") for match in yara_result.get("matches", [])],
        "yarax_status": yarax_result.get("status"),
        "yarax_matches": [match.get("rule") for match in yarax_result.get("matches", [])],
    }


def _write_csv(path: Path, results: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for result in results:
            writer.writerow({key: _safe_csv_text(value) for key, value in _csv_row(result).items()})


def _write_json_file(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json_dump(payload) + "\n", encoding="utf-8")


def _per_file_json_name(result: dict[str, Any]) -> str:
    source = result.get("source") or {}
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(source.get("name") or "sample")).strip("._") or "sample"
    path_key = str(source.get("path") or name).encode("utf-8", errors="surrogatepass")
    suffix = str(source.get("path_id") or hashlib.sha256(path_key).hexdigest())[:12]
    return f"{name[:100]}.{suffix}.json"


def _write_json_output(path: Path, report: dict[str, Any]) -> dict[str, Any]:
    report = _public_analysis_report(report)
    if path.suffix.lower() == ".jsonl":
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            for result in report["results"]:
                handle.write(json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n")
        return {"mode": "jsonl", "path": str(path.resolve())}
    if path.suffix.lower() == ".json":
        _write_json_file(path, report)
        return {"mode": "combined", "path": str(path.resolve())}

    path.mkdir(parents=True, exist_ok=True)
    file_map = []
    for result in report["results"]:
        output = path / _per_file_json_name(result)
        _write_json_file(output, result)
        file_map.append({"source": (result.get("source") or {}).get("id"), "analysis": output.name})
    manifest = {
        "schema_version": report["schema_version"],
        "engine_version": report["engine_version"],
        "analysis_mode": report["analysis_mode"],
        "summary": report["summary"],
        "errors": report["errors"],
        "files": file_map,
    }
    manifest_path = path / "_batch.json"
    _write_json_file(manifest_path, manifest)
    return {"mode": "per_file", "path": str(path.resolve()), "manifest": str(manifest_path.resolve())}


def _is_under(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except (OSError, ValueError):
        return False


def _collect_targets(args: argparse.Namespace) -> list[Path]:
    if args.file:
        target = Path(args.file).expanduser()
        if not target.is_file():
            raise ValueError(f"Input file does not exist or is not a regular file: {target}")
        return [target.resolve()]

    root = Path(args.directory).expanduser()
    if not root.is_dir():
        raise ValueError(f"Input directory does not exist or is not a directory: {root}")
    for raw_output in (args.json_output, args.csv_output, args.summary_output):
        if raw_output:
            output = Path(raw_output).expanduser()
            if output.is_file() and _is_under(output, root):
                raise ValueError("Existing output files inside the input tree are protected; choose a separate output directory")
    iterator = root.glob("*") if args.no_recursive else root.rglob("*")
    exclusions: list[Path] = []
    exact_exclusions: set[str] = set()
    if args.json_output:
        json_path = Path(args.json_output).expanduser()
        if json_path.suffix.lower() in {".json", ".jsonl"}:
            exact_exclusions.add(str(json_path.resolve()).casefold())
        else:
            exclusions.append(json_path.resolve())
    if args.csv_output:
        exact_exclusions.add(str(Path(args.csv_output).expanduser().resolve()).casefold())
    if args.summary_output:
        exact_exclusions.add(str(Path(args.summary_output).expanduser().resolve()).casefold())
    targets = []
    for path in iterator:
        if not path.is_file():
            continue
        resolved = path.resolve()
        if str(resolved).casefold() in exact_exclusions:
            continue
        if any(_is_under(resolved, directory) for directory in exclusions):
            continue
        targets.append(resolved)
    return sorted(targets, key=lambda item: str(item).casefold())


def _validate_output_targets(args: argparse.Namespace, targets: list[Path]) -> None:
    target_keys = {str(path.resolve()).casefold() for path in targets}
    json_path = Path(args.json_output).expanduser().resolve() if args.json_output else None
    csv_path = Path(args.csv_output).expanduser().resolve() if args.csv_output else None
    if json_path and str(json_path).casefold() in target_keys:
        raise ValueError("JSON output must not overwrite an input file")
    if json_path and json_path.suffix.lower() not in {".json", ".jsonl"} and json_path.exists() and not json_path.is_dir():
        raise ValueError("A per-file JSON output path must be a directory")
    if csv_path and str(csv_path).casefold() in target_keys:
        raise ValueError("CSV output must not overwrite an input file")
    if json_path and csv_path:
        if str(json_path).casefold() == str(csv_path).casefold():
            raise ValueError("JSON and CSV outputs must use different paths")
        if json_path.suffix.lower() not in {".json", ".jsonl"} and _is_under(csv_path, json_path):
            raise ValueError("CSV output must be outside the per-file JSON directory")
    summary_path = Path(args.summary_output).expanduser().resolve() if args.summary_output else None
    if summary_path:
        if str(summary_path).casefold() in target_keys or summary_path in {json_path, csv_path}:
            raise ValueError("Summary output must not overwrite inputs or another output")
        if json_path and json_path.suffix.lower() not in {".json", ".jsonl"} and _is_under(summary_path, json_path):
            raise ValueError("Summary output must be outside the per-file JSON directory")
    protected = [Path(path).expanduser().resolve() for path in (*args.knowledge, *args.rules, *args.yarax_rules)]
    if args.environment:
        protected.append(Path(args.environment).expanduser().resolve())
    for output in (json_path, csv_path, summary_path):
        if output and any(output == path or (path.is_dir() and _is_under(output, path)) for path in protected):
            raise ValueError("Output must not overwrite a rule, knowledge pack, or environment file")


def _analysis_report(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    try:
        targets = _collect_targets(args)
    except ValueError as exc:
        return {"status": "usage_error", "error": str(exc)}, EXIT_USAGE_ERROR
    except OSError as exc:
        return {"status": "operational_error", "error": f"{type(exc).__name__}: {exc}"}, EXIT_OPERATIONAL_ERROR
    if not targets:
        return {"status": "usage_error", "error": "No regular files were found to analyze"}, EXIT_USAGE_ERROR
    try:
        _validate_output_targets(args, targets)
        knowledge = load_knowledge(args.knowledge, include_builtin=not args.no_builtin_knowledge)
        environment = _load_environment(args.environment)
    except (ValueError, OSError) as exc:
        return {"status": "usage_error", "error": str(exc)}, EXIT_USAGE_ERROR

    scanner = YaraScanner(args.rules, timeout_seconds=args.yara_timeout) if args.rules else None
    yarax_scanner = YaraXScanner(args.yarax_rules, timeout_seconds=args.yara_timeout) if args.yarax_rules else None
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    yara_scan_errors = 0
    def analyze_target(target: Path) -> tuple[Path, dict[str, Any] | None, str | None]:
        try:
            result = analyze_file(target, max_file_size=args.max_file_size, recovery_scan=args.recovery_scan,
                                  environment=environment, knowledge=knowledge)
            return target, result, None
        except Exception as exc:
            return target, None, f"{type(exc).__name__}: {exc}"

    def accept(item: tuple[Path, dict[str, Any] | None, str | None]) -> None:
        nonlocal yara_scan_errors
        target, result, error = item
        if error is not None or result is None:
            errors.append({"path": str(target), "error": error or "No analysis returned"})
            return
        try:
            result["analysis_mode"] = "static_only"
            result["yara"] = scanner.scan_file(target) if scanner else not_requested_result()
            result["yara_x"] = yarax_scanner.scan_file(target) if yarax_scanner else not_requested_result()
            if result["yara"]["status"] in {"scan_error"} or result["yara_x"]["status"] in {"scan_error"}:
                yara_scan_errors += 1
            results.append(result)
        except Exception as exc:
            errors.append({"path": str(target), "error": f"{type(exc).__name__}: {exc}"})

    if args.workers == 1:
        for target in targets:
            accept(analyze_target(target))
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            batch_size = args.workers * 4
            for start in range(0, len(targets), batch_size):
                for item in pool.map(analyze_target, targets[start:start + batch_size]):
                    accept(item)

    scanner_status = scanner.status if scanner else {"status": "not_requested", "backend": None, "errors": []}
    yarax_scanner_status = (
        yarax_scanner.status if yarax_scanner else {"status": "not_requested", "backend": None, "errors": []}
    )
    report: dict[str, Any] = {
        "schema_version": "2.0",
        "engine_version": __version__,
        "analysis_mode": "static_only",
        "configuration": {"max_file_size": args.max_file_size, "recovery_scan": args.recovery_scan,
                          "workers": args.workers, "knowledge": knowledge.summary(),
                          "environment_source": str(Path(args.environment).resolve()) if args.environment else None},
        "summary": {
            "requested": len(targets),
            "analyzed": len(results),
            "operational_errors": len(errors),
            "recognized_lnk": sum(bool((item.get("parse") or {}).get("recognized_lnk")) for item in results),
            "yara": scanner_status,
            "yara_x": yarax_scanner_status,
            "corpus": summarize_analyses(results),
        },
        "results": results,
        "errors": errors,
        "outputs": {},
    }

    report = _public_analysis_report(report)
    results = report["results"]
    try:
        if args.json_output:
            report["outputs"]["json"] = _write_json_output(Path(args.json_output).expanduser(), report)
        if args.csv_output:
            csv_path = Path(args.csv_output).expanduser()
            _write_csv(csv_path, results)
            report["outputs"]["csv"] = str(csv_path.resolve())
        if args.summary_output:
            summary_path = Path(args.summary_output).expanduser()
            _write_json_file(summary_path, {key: value for key, value in report.items() if key not in {"results", "outputs"}})
            report["outputs"]["summary"] = str(summary_path.resolve())
    except OSError as exc:
        report["errors"].append({"path": "output", "error": f"{type(exc).__name__}: {exc}"})
        report["summary"]["operational_errors"] += 1

    if errors or report["summary"]["operational_errors"] or yara_scan_errors:
        return report, EXIT_OPERATIONAL_ERROR
    if (scanner and not scanner.ready) or (yarax_scanner and not yarax_scanner.ready):
        return report, EXIT_YARA_UNAVAILABLE
    return report, EXIT_OK


def _expand_json_inputs(paths: Iterable[str]) -> list[Path]:
    expanded: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if path.is_dir():
            expanded.extend(candidate for candidate in path.rglob("*")
                            if candidate.is_file() and candidate.suffix.lower() in {".json", ".jsonl"} and candidate.name != "_batch.json")
        elif path.is_file():
            expanded.append(path)
        else:
            raise ValueError(f"Analysis JSON path does not exist: {path}")
    unique = {str(path.resolve()).casefold(): path.resolve() for path in expanded}
    return sorted(unique.values(), key=lambda item: str(item).casefold())


def _load_bundle(path: str | Path) -> RuleBundle:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    allowed = {item.name for item in fields(RuleBundle)}
    values = {key: value for key, value in payload.items() if key in allowed}
    values["features"] = [RuleFeature(**item) for item in values.get("features", [])]
    return RuleBundle(**values)


def _run_analyze(args: argparse.Namespace) -> int:
    report, exit_code = _analysis_report(args)
    report = _public_analysis_report(report, (args.file, args.directory))
    if args.print_results or args.output_format == "json":
        print(_json_dump(report))
    else:
        print(render_report(report, color=args.color, stream=sys.stdout))
    return exit_code


def _run_yara_generate(args: argparse.Namespace) -> int:
    try:
        inputs = _expand_json_inputs(args.analysis)
        output = Path(args.output_dir).expanduser().resolve()
        if output.exists() and (not output.is_dir() or any(output.iterdir())):
            raise ValueError("Rule output directory must be new or empty")
        if any(_is_under(path, output) for path in inputs):
            raise ValueError("Rule output directory must not contain input analyses")
        analyses = load_analysis_inputs(inputs)
        bundle = generate_rule_bundle(
            analyses,
            rule_id=args.rule_id,
            min_support_rate=args.min_support_rate,
            min_feature_matches=args.min_feature_matches,
            allow_singleton=args.allow_singleton,
        )
        compiler = compile_portable_rule(bundle.portable_raw)
        bundle.quality = {"compiler_validation": compiler}
        outputs = save_rule_bundle(bundle, args.output_dir)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(_json_dump({"status": "error", "error": f"{type(exc).__name__}: {exc}"}))
        return EXIT_USAGE_ERROR
    response = {
        "status": "generated",
        "quality_status": bundle.quality_status,
        "sample_count": bundle.sample_count,
        "compiler_validation": compiler,
        "outputs": outputs,
        "warnings": bundle.warnings,
    }
    print(_json_dump(response))
    return EXIT_OK if compiler.get("compiled") else EXIT_YARA_UNAVAILABLE


def _run_yara_evaluate(args: argparse.Namespace) -> int:
    try:
        bundle = _load_bundle(args.bundle)
        positive_paths = _expand_json_inputs(args.positives)
        benign_paths = _expand_json_inputs(args.benign)
        out_paths = _expand_json_inputs(args.out_cluster) if args.out_cluster else []
        if args.output and Path(args.output).expanduser().resolve() in {Path(args.bundle).resolve(), *positive_paths, *benign_paths, *out_paths}:
            raise ValueError("Evaluation output must not overwrite the rule bundle or analysis inputs")
        positives = load_analysis_inputs(positive_paths)
        benign = load_analysis_inputs(benign_paths)
        out_cluster = load_analysis_inputs(out_paths)
        quality = evaluate_rule_bundle(
            bundle,
            positives,
            benign,
            out_cluster,
            min_tpr=args.min_tpr,
            max_benign_fpr=args.max_benign_fpr,
        )
        compiler = compile_portable_rule(bundle.portable_raw)
        quality["compiler_validation"] = compiler
        report = {"rule_id": bundle.rule_id, **quality}
        if args.output:
            _write_json_file(Path(args.output).expanduser(), report)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(_json_dump({"status": "error", "error": f"{type(exc).__name__}: {exc}"}))
        return EXIT_USAGE_ERROR
    print(_json_dump(report))
    if not compiler.get("compiled"):
        return EXIT_YARA_UNAVAILABLE
    return EXIT_OK if report["quality_status"] == "validated" else EXIT_QUALITY_NOT_MET


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return parsed


def _nonnegative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be a nonnegative integer")
    return parsed


def _load_environment(path: str | None) -> dict[str, str] | None:
    if not path:
        return None
    with Path(path).open("rb") as handle:
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise ValueError("Environment mapping exceeds 64 KiB")
    mapping = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(mapping, dict) or len(mapping) > 128:
        raise ValueError("Environment mapping must be a JSON object with at most 128 variables")
    if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or not isinstance(value, str)
           or len(value) > 4096 or "\x00" in value for key, value in mapping.items()):
        raise ValueError("Environment mapping requires valid variable names and bounded string values")
    if len({key.casefold() for key in mapping}) != len(mapping):
        raise ValueError("Environment variable names conflict when case is ignored")
    return mapping


def _run_cluster(args: argparse.Namespace) -> int:
    try:
        inputs = _expand_json_inputs(args.analysis)
        if not inputs:
            raise ValueError("No analysis JSON/JSONL files found")
        output = Path(args.output_dir).expanduser().resolve()
        if output.exists() and (not output.is_dir() or any(output.iterdir())):
            raise ValueError("Cluster output directory must be new or empty")
        if any(output == path or _is_under(path, output) for path in inputs):
            raise ValueError("Cluster output must not contain an input analysis")
        analyses = load_analysis_inputs(inputs)
        benign_hashes = []
        if args.benign_sha256:
            benign_hashes = [line.strip() for line in Path(args.benign_sha256).read_text(encoding="utf-8-sig").splitlines() if line.strip()]
        report = cluster_analyses(analyses, method=args.method, min_cluster_size=args.min_cluster_size,
                                 benign_sha256=benign_hashes)
        outputs = save_cluster_report(report, output)
        response = {"status": "clustered", "summary": report["summary"], "outputs": outputs}
        if args.generate_rules:
            response["candidate_rules"] = generate_cluster_rules(analyses, report, output / "rules")
        print(_json_dump(response))
        return EXIT_OK
    except (OSError, ValueError, TypeError) as exc:
        print(_json_dump({"status": "error", "error": str(exc)}))
        return EXIT_USAGE_ERROR


def _run_knowledge(args: argparse.Namespace) -> int:
    try:
        if args.knowledge_action == "import-attack":
            from .knowledge import import_attack_stix

            response = import_attack_stix(args.source, args.output, overwrite=args.overwrite)
        else:
            knowledge = load_knowledge(args.knowledge, include_builtin=not args.no_builtin_knowledge)
            response = {"status": "valid", **knowledge.summary()}
            if args.knowledge_action == "list":
                response["rules"] = [{key: rule[key] for key in ("id", "name", "pack_id", "description", "techniques", "references") if key in rule}
                                     for rule in knowledge.rules]
                response["techniques"] = list(knowledge.techniques.values())
                response["executables"] = list(knowledge.executables.values())
        print(_json_dump(response))
        return EXIT_OK
    except (OSError, ValueError) as exc:
        print(_json_dump({"status": "error", "error": str(exc)}))
        return EXIT_USAGE_ERROR


def _run_doctor(args: argparse.Namespace) -> int:
    from importlib.metadata import PackageNotFoundError, version

    backends = {}
    for name in ("yara-python", "yara-x"):
        try:
            backends[name] = {"installed": True, "version": version(name), "engine_tested": False}
        except PackageNotFoundError:
            backends[name] = {"installed": False, "required_for_static_analysis": False}
    try:
        knowledge = load_knowledge().summary()
    except ValueError as exc:
        print(_json_dump({"status": "error", "error": str(exc)}))
        return EXIT_OPERATIONAL_ERROR
    print(_json_dump({"status": "ok", "engine_version": __version__, "python": sys.version.split()[0],
                      "interpreter": sys.executable, "optional_backends": backends, "knowledge": knowledge,
                      "network_access": False, "sample_execution": False}))
    return EXIT_OK


def _run_interactive(args: argparse.Namespace) -> int:
    print("LNKer static analysis: 1 = file, 2 = directory, 3 = knowledge catalog, 4 = environment check, q = quit")
    try:
        choice = input("Choose an action: ").strip().lower()
        if choice in {"q", "quit", ""}:
            return EXIT_OK
        if choice in {"3", "4"}:
            return main(["knowledge", "list"] if choice == "3" else ["doctor"])
        if choice not in {"1", "2"}:
            print("Unknown action.")
            return EXIT_USAGE_ERROR
        path = input("Input path (the target will not be executed): ").strip().strip('"')
        output = input("Optional JSON/JSONL output path, or Enter for console only: ").strip().strip('"')
        command = ["analyze", "-f" if choice == "1" else "-d", path]
        if output:
            command.extend(["-j", output])
        return main(command)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return EXIT_OK


def _add_knowledge_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--knowledge", action="append", default=[], help="local JSON knowledge pack; repeatable")
    parser.add_argument("--no-builtin-knowledge", action="store_true", help="do not load the bundled knowledge pack")


def _add_analyze_arguments(parser: argparse.ArgumentParser) -> None:
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("-f", "--file", help="analyze one file")
    inputs.add_argument("-d", "--dir", dest="directory", help="recursively analyze regular files in a directory")
    parser.add_argument("-j", "--json", dest="json_output", help="combined .json, record-per-line .jsonl, or per-file JSON directory")
    parser.add_argument("-c", "--csv", dest="csv_output", help="write a flattened UTF-8 CSV file")
    parser.add_argument("--summary", dest="summary_output", help="write corpus counts and configuration without per-file details")
    parser.add_argument("--workers", type=_positive_int, default=1, help="bounded concurrent parsing workers (default: 1)")
    parser.add_argument("--environment", help="local JSON variable mapping; analyst host variables are never inherited")
    parser.add_argument("--recovery-scan", type=_nonnegative_int, default=1024 * 1024, help="maximum resynchronization search bytes; 0 disables sliding searches")
    _add_knowledge_arguments(parser)
    parser.add_argument(
        "-p",
        "--print",
        dest="print_results",
        action="store_true",
        help="print full analysis JSON (legacy alias for --format json)",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="stdout format (default: text)",
    )
    parser.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="terminal color mode for text output (default: auto)",
    )
    parser.add_argument("--no-recursive", action="store_true", help="do not descend into child directories")
    parser.add_argument("--rules", action="append", default=[], help="classic YARA rule file/directory; repeatable")
    parser.add_argument("--yarax-rules", action="append", default=[], help="YARA-X .yarax rule file/directory; repeatable")
    parser.add_argument("--yara-timeout", type=_positive_int, default=10, help="per-file YARA timeout in seconds (default: 10)")
    parser.add_argument("--max-file-size", type=_positive_int, default=256 * 1024 * 1024, help="maximum bytes read per file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lnker",
        description="Bounds-checked, static Windows Shell Link parsing and detection",
    )
    parser.add_argument("--version", action="version", version=f"LNKer {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="parse and statically enrich one file or a directory")
    _add_analyze_arguments(analyze)
    analyze.set_defaults(handler=_run_analyze)

    from .vt_reports import run_cli as run_vt_reports
    vt_reports = subparsers.add_parser("vt-reports", help="classify offline VirusTotal v3 JSON reports by LNK static role")
    vt_reports.add_argument("--dir", dest="directory", required=True)
    vt_reports.add_argument("--output-dir", required=True, help="new or empty output directory outside the input tree")
    vt_reports.add_argument("--workers", type=_positive_int, default=8)
    _add_knowledge_arguments(vt_reports)
    vt_reports.set_defaults(handler=run_vt_reports)

    generate = subparsers.add_parser("yara-generate", help="generate candidate YARA rules from analysis JSON")
    generate.add_argument("--analysis", nargs="+", required=True, help="analysis JSON files/directories")
    generate.add_argument("--rule-id", required=True)
    generate.add_argument("--output-dir", required=True)
    generate.add_argument("--min-support-rate", type=float, default=0.6)
    generate.add_argument("--min-feature-matches", type=_positive_int, default=2)
    generate.add_argument("--allow-singleton", action="store_true", help="emit an explicitly unvalidated single-sample IOC rule")
    generate.set_defaults(handler=_run_yara_generate)

    evaluate = subparsers.add_parser("yara-evaluate", help="evaluate a generated rule on held-out analysis JSON")
    evaluate.add_argument("--bundle", required=True, help="generated .quality.json bundle")
    evaluate.add_argument("--positives", nargs="+", required=True)
    evaluate.add_argument("--benign", nargs="+", required=True)
    evaluate.add_argument("--out-cluster", nargs="*", default=[])
    evaluate.add_argument("--min-tpr", type=float, default=0.8)
    evaluate.add_argument("--max-benign-fpr", type=float, default=0.001)
    evaluate.add_argument("--output", help="optional evaluation JSON output")
    evaluate.set_defaults(handler=_run_yara_evaluate)

    cluster = subparsers.add_parser("cluster", help="group analysis JSON/JSONL by command template or structural signature")
    cluster.add_argument("--analysis", nargs="+", required=True)
    cluster.add_argument("--output-dir", required=True, help="new or empty output directory")
    cluster.add_argument("--method", choices=("template", "structural"), default="template")
    cluster.add_argument("--min-cluster-size", type=_positive_int, default=2)
    cluster.add_argument("--benign-sha256", help="text file with one known-benign SHA-256 per line")
    cluster.add_argument("--generate-rules", action="store_true", help="emit unvalidated rules for eligible non-benign clusters")
    cluster.set_defaults(handler=_run_cluster)

    knowledge = subparsers.add_parser("knowledge", help="inspect, validate, or import offline knowledge packs")
    actions = knowledge.add_subparsers(dest="knowledge_action", required=True)
    for name in ("list", "validate"):
        action = actions.add_parser(name)
        _add_knowledge_arguments(action)
        action.set_defaults(handler=_run_knowledge)
    importer = actions.add_parser("import-attack", help="convert a local MITRE ATT&CK STIX bundle to metadata")
    importer.add_argument("--source", required=True)
    importer.add_argument("--output", required=True)
    importer.add_argument("--overwrite", action="store_true", help="replace an existing output knowledge pack")
    importer.set_defaults(handler=_run_knowledge)
    subparsers.add_parser("doctor", help="check Python, bundled knowledge, and optional engine installations").set_defaults(handler=_run_doctor)
    subparsers.add_parser("interactive", help="one-shot terminal menu using the same command-line pipeline").set_defaults(handler=_run_interactive)
    return parser


def _normalize_legacy_argv(argv: Sequence[str]) -> list[str]:
    values = list(argv)
    commands = {"analyze", "yara-generate", "yara-evaluate", "vt-reports", "cluster", "knowledge", "doctor", "interactive"}
    if values and values[0] not in commands and any(flag in values for flag in ("-f", "--file", "-d", "--dir")):
        return ["analyze", *values]
    return values


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    normalized = _normalize_legacy_argv(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(normalized)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
