"""Offline knowledge packs and bounded rules over recovered LNK observations."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit


SCHEMA_VERSION = 1
MAX_PACK_BYTES = 16 * 1024 * 1024
MAX_STIX_BYTES = 128 * 1024 * 1024
MAX_RULES = 2048
MAX_VALUES = 2048
MAX_TEXT = 65536
ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
TECHNIQUE_PATTERN = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z")
FIELD_PATTERN = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*(?:\.(?:[a-zA-Z_][a-zA-Z0-9_]*|\*)){0,7}\Z")
ALLOWED_ROOTS = {"canonical", "header", "parse", "anomalies", "overlay"}
ALLOWED_CHAIN_FIELDS = {"primary_role", "secondary_roles", "evidence"}


class KnowledgeError(ValueError):
    """A pack or import cannot be interpreted without ambiguity."""


@dataclass(frozen=True)
class KnowledgeBase:
    packs: tuple[dict[str, Any], ...]
    techniques: dict[str, dict[str, Any]]
    executables: dict[str, dict[str, Any]]
    rules: tuple[dict[str, Any], ...]
    metadata_conflicts: tuple[dict[str, str], ...] = ()

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "packs": copy.deepcopy(list(self.packs)),
            "technique_count": len(self.techniques),
            "executable_count": len(self.executables),
            "rule_count": len(self.rules),
            "metadata_conflicts": copy.deepcopy(list(self.metadata_conflicts)),
            "network_access": False,
            "affects_intrinsic_assessment": False,
        }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise KnowledgeError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise KnowledgeError(f"Non-finite JSON number: {value}")


def _read_json(path: Path, limit: int) -> tuple[dict[str, Any], str]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
        if len(raw) > limit:
            raise KnowledgeError(f"{path}: file exceeds {limit} bytes")
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise KnowledgeError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise KnowledgeError(f"{path}: expected a JSON object")
    return data, hashlib.sha256(raw).hexdigest()


def _keys(value: Any, required: set[str], optional: set[str], location: str) -> None:
    if not isinstance(value, dict):
        raise KnowledgeError(f"{location}: expected an object")
    missing, unknown = required - value.keys(), value.keys() - required - optional
    if missing or unknown:
        raise KnowledgeError(f"{location}: missing keys {sorted(missing)}, unsupported keys {sorted(unknown)}")


def _string(value: Any, location: str, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or "\x00" in value:
        raise KnowledgeError(f"{location}: expected nonempty text of at most {maximum} characters")
    return value


def _strings(value: Any, location: str, maximum: int = 64) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise KnowledgeError(f"{location}: expected a list with at most {maximum} items")
    for item in value:
        _string(item, location, 1024)
    if len(value) != len(set(value)):
        raise KnowledgeError(f"{location}: duplicate entries")
    return value


def _identifier(value: Any, location: str, *, technique: bool = False) -> str:
    _string(value, location, 128)
    if not (TECHNIQUE_PATTERN if technique else ID_PATTERN).fullmatch(value):
        raise KnowledgeError(f"{location}: invalid identifier {value!r}")
    return value


def _url(value: Any, location: str) -> str:
    _string(value, location, 2048)
    try:
        parsed = urlsplit(value)
        valid = parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password
    except ValueError:
        valid = False
    if not valid or any(character.isspace() for character in value):
        raise KnowledgeError(f"{location}: expected an HTTPS source URL without credentials")
    return value


def _references(value: Any, location: str) -> None:
    for url in _strings(value, location):
        _url(url, location)


def _field(value: Any, location: str) -> None:
    _string(value, location, 256)
    if not FIELD_PATTERN.fullmatch(value):
        raise KnowledgeError(f"{location}: invalid field path")
    parts = value.split(".")
    allowed = parts[0] in ALLOWED_ROOTS or value == "source.name"
    allowed = allowed or (len(parts) >= 2 and parts[0] == "attack_chain" and parts[1] in ALLOWED_CHAIN_FIELDS)
    allowed = allowed or (len(parts) >= 2 and parts[0] == "taxonomy" and parts[1] == "features")
    if not allowed:
        raise KnowledgeError(f"{location}: field is outside static observation scope")


def _predicate(value: Any, location: str, depth: int = 0, budget: list[int] | None = None) -> None:
    budget = [0] if budget is None else budget
    budget[0] += 1
    if depth > 8 or budget[0] > 128:
        raise KnowledgeError(f"{location}: predicate exceeds depth or node limit")
    if not isinstance(value, dict):
        raise KnowledgeError(f"{location}: expected a predicate object")
    groups = set(value) & {"all", "any"}
    if groups:
        if len(groups) != 1 or len(value) != 1:
            raise KnowledgeError(f"{location}: use exactly one all/any group")
        operator = next(iter(groups))
        children = value[operator]
        if not isinstance(children, list) or not 1 <= len(children) <= 32:
            raise KnowledgeError(f"{location}: all/any requires 1 to 32 predicates")
        for index, child in enumerate(children):
            _predicate(child, f"{location}.{operator}[{index}]", depth + 1, budget)
        return
    _keys(value, {"field", "op"}, {"value", "case_sensitive"}, location)
    _field(value["field"], location)
    if value["op"] not in ("equals", "contains", "exists"):
        raise KnowledgeError(f"{location}: supported operators are equals, contains, exists")
    if "case_sensitive" in value and not isinstance(value["case_sensitive"], bool):
        raise KnowledgeError(f"{location}: case_sensitive must be a boolean")
    if value["op"] == "exists":
        if "value" in value or "case_sensitive" in value:
            raise KnowledgeError(f"{location}: exists takes no value or case_sensitive option")
    else:
        item = value.get("value")
        if isinstance(item, str):
            _string(item, location, 1024)
        elif value["op"] != "equals" or type(item) not in (bool, int):
            raise KnowledgeError(f"{location}: contains needs text; equals needs text, boolean, or integer")


def validate_pack(pack: dict[str, Any]) -> None:
    """Validate the complete local JSON format before any rules are evaluated."""
    _keys(pack, {"schema_version", "id", "version", "name", "sources"},
          {"description", "techniques", "executables", "rules", "imported_from"}, "pack")
    if type(pack["schema_version"]) is not int or pack["schema_version"] != SCHEMA_VERSION:
        raise KnowledgeError("pack: unsupported schema_version")
    _identifier(pack["id"], "pack.id")
    _string(pack["version"], "pack.version", 128)
    _string(pack["name"], "pack.name", 256)
    if "description" in pack:
        _string(pack["description"], "pack.description")
    if not isinstance(pack["sources"], list) or not 1 <= len(pack["sources"]) <= 128:
        raise KnowledgeError("pack.sources: expected 1 to 128 sources")
    for source in pack["sources"]:
        _keys(source, {"name", "url"}, {"accessed"}, "source")
        _string(source["name"], "source.name", 256)
        _url(source["url"], "source.url")
        if "accessed" in source:
            _string(source["accessed"], "source.accessed", 40)
    if "imported_from" in pack:
        imported = pack["imported_from"]
        _keys(imported, {"path", "sha256", "bundle_id"}, set(), "imported_from")
        _string(imported["path"], "imported_from.path")
        _string(imported["bundle_id"], "imported_from.bundle_id", 256)
        if not isinstance(imported["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", imported["sha256"]):
            raise KnowledgeError("imported_from.sha256: invalid SHA-256")
    for collection in ("techniques", "executables", "rules"):
        items = pack.get(collection, [])
        if not isinstance(items, list) or len(items) > (MAX_RULES if collection == "rules" else 10000):
            raise KnowledgeError(f"pack.{collection}: invalid list or excessive size")
        seen: set[str] = set()
        for item in items:
            if collection == "techniques":
                _keys(item, {"id", "name", "url"}, {"description", "tactics", "modified", "version", "stix_id"}, collection)
                _identifier(item["id"], "technique.id", technique=True)
                _url(item["url"], "technique.url")
                if "tactics" in item:
                    _strings(item["tactics"], "technique.tactics")
                for key in ("modified", "version", "stix_id"):
                    if key in item:
                        _string(item[key], f"technique.{key}", 256)
            elif collection == "executables":
                _keys(item, {"id", "name", "aliases", "description", "references"}, {"techniques"}, collection)
                _identifier(item["id"], "executable.id")
                aliases = _strings(item["aliases"], "executable.aliases")
                if not aliases or any(not re.fullmatch(r"[a-z0-9_.-]+", alias) for alias in aliases):
                    raise KnowledgeError("executable.aliases: expected lowercase executable basenames")
                _references(item["references"], "executable.references")
            else:
                _keys(item, {"id", "name", "description", "when", "references"}, {"techniques", "severity", "tags"}, collection)
                _identifier(item["id"], "rule.id")
                _predicate(item["when"], f"rule {item['id']}")
                _references(item["references"], "rule.references")
                if item.get("severity", "informational") not in ("informational", "low", "medium", "high"):
                    raise KnowledgeError("rule.severity: invalid severity")
                if "tags" in item:
                    _strings(item["tags"], "rule.tags")
            _string(item["name"], f"{collection}.name", 256)
            if "description" in item:
                _string(item["description"], f"{collection}.description")
            for technique in _strings(item.get("techniques", []), f"{collection}.techniques"):
                _identifier(technique, "technique reference", technique=True)
            if item["id"] in seen:
                raise KnowledgeError(f"{collection}: duplicate ID {item['id']}")
            seen.add(item["id"])


def load_knowledge(paths: Iterable[str | Path] = (), *, include_builtin: bool = True) -> KnowledgeBase:
    """Load packs without network access; external technique metadata takes precedence."""
    if isinstance(paths, (str, Path)):
        paths = (paths,)
    files = ([Path(__file__).with_name("data") / "knowledge.json"] if include_builtin else []) + [Path(path) for path in paths]
    if len(files) > 32:
        raise KnowledgeError("At most 32 knowledge packs may be loaded")
    packs: dict[str, dict[str, Any]] = {}
    techniques: dict[str, dict[str, Any]] = {}
    executables: dict[str, dict[str, Any]] = {}
    rules: dict[str, dict[str, Any]] = {}
    aliases: dict[str, str] = {}
    conflicts: list[dict[str, str]] = []
    for path in files:
        pack, digest = _read_json(path, MAX_PACK_BYTES)
        validate_pack(pack)
        existing_pack = packs.get(pack["id"])
        if existing_pack:
            if existing_pack["sha256"] == digest:
                continue
            raise KnowledgeError(f"Conflicting pack ID: {pack['id']}")
        provenance = {"id": pack["id"], "version": pack["version"], "name": pack["name"],
                      "sha256": digest, "path": str(path.resolve()), "sources": pack["sources"]}
        if "imported_from" in pack:
            provenance["imported_from"] = pack["imported_from"]
        packs[pack["id"]] = provenance
        for collection, target in (("techniques", techniques), ("executables", executables), ("rules", rules)):
            for definition in pack.get(collection, []):
                item = copy.deepcopy(definition)
                item["pack_id"] = pack["id"]
                existing = target.get(item["id"])
                if existing:
                    if collection != "techniques":
                        raise KnowledgeError(f"Conflicting {collection} ID: {item['id']}")
                    conflicts.append({"technique_id": item["id"], "previous_pack": existing["pack_id"],
                                      "selected_pack": pack["id"], "policy": "last_explicit_pack_wins"})
                if collection == "executables":
                    for alias in item["aliases"]:
                        if alias in aliases:
                            raise KnowledgeError(f"Executable alias {alias!r} already belongs to {aliases[alias]}")
                        aliases[alias] = item["id"]
                target[item["id"]] = item
    if len(rules) > MAX_RULES:
        raise KnowledgeError(f"Combined packs exceed {MAX_RULES} rules")
    for item in list(rules.values()) + list(executables.values()):
        missing = set(item.get("techniques", [])) - techniques.keys()
        if missing:
            raise KnowledgeError(f"{item['id']}: undefined technique references {sorted(missing)}")
    return KnowledgeBase(tuple(packs.values()), techniques, executables,
                         tuple(rules[key] for key in sorted(rules)), tuple(conflicts))


def _resolve(result: dict[str, Any], field: str, warnings: set[str]) -> list[tuple[str, Any]]:
    values: list[tuple[str, Any]] = [("", result)]
    for segment in field.split("."):
        next_values: list[tuple[str, Any]] = []
        for prefix, value in values:
            remaining = MAX_VALUES - len(next_values)
            if remaining <= 0:
                warnings.add("field_value_limit")
                break
            if segment == "*" and isinstance(value, list):
                next_values.extend((f"{prefix}[{index}]", item) for index, item in enumerate(value[:remaining]))
                if len(value) > remaining:
                    warnings.add("field_value_limit")
            elif isinstance(value, dict) and segment in value:
                next_values.append((f"{prefix}.{segment}".lstrip("."), value[segment]))
        if len(next_values) > MAX_VALUES:
            warnings.add("field_value_limit")
        values = next_values[:MAX_VALUES]
    flattened: list[tuple[str, Any]] = []
    for prefix, value in values:
        remaining = MAX_VALUES - len(flattened)
        if remaining <= 0:
            warnings.add("field_value_limit")
            break
        if isinstance(value, list):
            flattened.extend((f"{prefix}[{index}]", item) for index, item in enumerate(value[:remaining]))
            if len(value) > remaining:
                warnings.add("field_value_limit")
        else:
            flattened.append((prefix, value))
        if len(flattened) > MAX_VALUES:
            warnings.add("field_value_limit")
            break
    return flattened[:MAX_VALUES]


def _match(predicate: dict[str, Any], result: dict[str, Any], warnings: set[str]) -> tuple[bool, list[dict[str, Any]]]:
    for operator in ("all", "any"):
        if operator in predicate:
            findings = [_match(child, result, warnings) for child in predicate[operator]]
            matched = all(item[0] for item in findings) if operator == "all" else any(item[0] for item in findings)
            return matched, [evidence for success, items in findings if success for evidence in items] if matched else []
    operator = predicate["op"]
    expected = predicate.get("value")
    for field, observed in _resolve(result, predicate["field"], warnings):
        if operator == "exists":
            matched = observed is not None and observed != "" and observed != [] and observed != {}
        elif isinstance(observed, str) and isinstance(expected, str):
            truncated = len(observed) > MAX_TEXT
            if truncated:
                warnings.add("field_text_limit")
            actual, wanted = observed[:MAX_TEXT], expected
            if not predicate.get("case_sensitive", False):
                actual, wanted = actual.casefold(), wanted.casefold()
            matched = wanted in actual if operator == "contains" else not truncated and actual == wanted
        else:
            matched = operator == "equals" and type(observed) is type(expected) and observed == expected
        if matched:
            preview = observed[:240] if isinstance(observed, str) else observed
            if isinstance(preview, (dict, list)):
                preview = {"type": type(preview).__name__, "item_count": len(preview)}
            evidence = {"field": field, "operator": operator, "observed": preview}
            if operator != "exists":
                evidence["expected"] = expected
            return True, [evidence]
    return False, []


def evaluate_knowledge(result: dict[str, Any], knowledge: KnowledgeBase) -> dict[str, Any]:
    """Return contextual findings without mutating the input or its intrinsic verdict."""
    warnings: set[str] = set()
    findings = []
    technique_ids: set[str] = set()
    for rule in knowledge.rules:
        matched, evidence = _match(rule["when"], result, warnings)
        if not matched:
            continue
        technique_ids.update(rule.get("techniques", []))
        findings.append({"rule_id": rule["id"], "name": rule["name"], "description": rule["description"],
                         "severity": rule.get("severity", "informational"), "pack_id": rule["pack_id"],
                         "techniques": list(rule.get("techniques", [])), "references": list(rule["references"]),
                         "tags": list(rule.get("tags", [])), "evidence": evidence})
    observed = {value.casefold() for _, value in _resolve(result, "canonical.executables", warnings) if isinstance(value, str)}
    executable_context = []
    for identifier in sorted(knowledge.executables):
        item = knowledge.executables[identifier]
        matched_aliases = sorted(observed.intersection(item["aliases"]))
        if matched_aliases:
            executable_context.append({**copy.deepcopy(item), "observed_aliases": matched_aliases,
                                       "assessment": "name_reference_only"})
    return {
        "schema_version": SCHEMA_VERSION,
        "scope": "static_observable_context",
        "packs": copy.deepcopy(list(knowledge.packs)),
        "matched_rules": findings,
        "technique_candidates": [copy.deepcopy(knowledge.techniques[key]) for key in sorted(technique_ids)],
        "executable_context": executable_context,
        "metadata_conflicts": copy.deepcopy(list(knowledge.metadata_conflicts)),
        "affects_intrinsic_assessment": False,
        "uses_associated_payload_verdict": False,
        "execution_confirmed": False,
        "evaluation_complete": not warnings,
        "warnings": sorted(warnings),
        "limitations": ["static_observations_only", "technique_candidates_are_not_confirmed_behavior",
                        "executable_names_do_not_prove_file_identity", "knowledge_sources_are_not_authenticated_by_hash"],
    }


def import_attack_stix(source: str | Path, out: str | Path, *, overwrite: bool = False) -> dict[str, Any]:
    """Convert active MITRE attack-pattern records from a local STIX bundle to metadata."""
    source_path, output_path = Path(source), Path(out)
    if source_path.resolve() == output_path.resolve():
        raise KnowledgeError("Source and output must be different files")
    bundle, digest = _read_json(source_path, MAX_STIX_BYTES)
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise KnowledgeError("Expected a STIX bundle with an objects array")
    bundle_id = _string(bundle.get("id"), "bundle.id", 256)
    records: dict[str, dict[str, Any]] = {}
    skipped = 0
    for obj in bundle["objects"]:
        if not isinstance(obj, dict):
            raise KnowledgeError("STIX objects must be JSON objects")
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            skipped += 1
            continue
        references = obj.get("external_references", [])
        if not isinstance(references, list):
            raise KnowledgeError("STIX external_references must be an array")
        ids = {ref.get("external_id") for ref in references if isinstance(ref, dict)
               and ref.get("source_name") == "mitre-attack" and isinstance(ref.get("external_id"), str)}
        if not ids:
            skipped += 1
            continue
        if len(ids) != 1:
            raise KnowledgeError("STIX attack-pattern has ambiguous MITRE identifiers")
        identifier = _identifier(next(iter(ids)), "STIX technique", technique=True)
        item = {"id": identifier, "name": _string(obj.get("name"), "STIX name", 256),
                "url": "https://attack.mitre.org/techniques/" + identifier.replace(".", "/") + "/"}
        for key, destination in (("modified", "modified"), ("x_mitre_version", "version"), ("id", "stix_id")):
            if key in obj:
                item[destination] = _string(obj[key], f"STIX {key}", 256)
        if isinstance(obj.get("description"), str) and obj["description"].strip():
            item["description"] = obj["description"][:4096]
        phases = obj.get("kill_chain_phases", [])
        if not isinstance(phases, list):
            raise KnowledgeError("STIX kill_chain_phases must be an array")
        item["tactics"] = sorted({phase["phase_name"] for phase in phases if isinstance(phase, dict)
                                  and phase.get("kill_chain_name") == "mitre-attack" and isinstance(phase.get("phase_name"), str)})
        if identifier in records and records[identifier] != item:
            raise KnowledgeError(f"Conflicting STIX revisions for {identifier}; import one ATT&CK release")
        records[identifier] = item
    if not records:
        raise KnowledgeError("No active MITRE ATT&CK technique records found")
    pack = {"schema_version": SCHEMA_VERSION, "id": "mitre-attack-" + digest[:12], "version": digest[:16],
            "name": "Imported MITRE ATT&CK metadata", "sources": [{"name": "MITRE ATT&CK STIX data",
            "url": "https://github.com/mitre-attack/attack-stix-data"}],
            "imported_from": {"path": str(source_path.resolve()), "sha256": digest, "bundle_id": bundle_id},
            "techniques": [records[key] for key in sorted(records)], "executables": [], "rules": []}
    validate_pack(pack)
    encoded = (json.dumps(pack, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(encoded) > MAX_PACK_BYTES:
        raise KnowledgeError("Imported metadata exceeds the knowledge pack size limit")
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if overwrite:
            descriptor, temporary = tempfile.mkstemp(prefix=".lnker-knowledge-", suffix=".json", dir=output_path.parent)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(encoded)
                os.replace(temporary, output_path)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        else:
            with output_path.open("xb") as handle:
                handle.write(encoded)
    except OSError as exc:
        raise KnowledgeError(f"Cannot write knowledge pack {output_path}: {exc}") from exc
    return {"output": str(output_path.resolve()), "pack_id": pack["id"], "technique_count": len(records),
            "skipped_objects": skipped, "source_sha256": digest, "pack_sha256": hashlib.sha256(encoded).hexdigest(),
            "rules_generated": 0, "network_access": False}
