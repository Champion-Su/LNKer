from __future__ import annotations

import base64
import binascii
import html
import math
import ntpath
import os
import re
import unicodedata
from collections import Counter
from typing import Any


URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>]+")
UNC_RE = re.compile(r"\\\\[^\\\s]+\\[^\s\"']+")
EXECUTABLE_RE = re.compile(
    r"(?i)(?:^|[\\/\s\"';&|()])([a-z0-9_.-]+\.(?:exe|com|scr|dll|cpl|bat|cmd|ps1|vbs|vbe|wsf|wsh|js|jse|hta|msi|chm|jar))\b"
)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/])")

LOLBINS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "certutil.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe", "forfiles.exe", "pcalua.exe",
    "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "wmic.exe", "control.exe",
}
INDIRECT_EXECUTORS = {
    "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "cmd.exe",
    "powershell.exe", "pwsh.exe", "forfiles.exe", "pcalua.exe", "msiexec.exe",
}
DOWNLOAD_PATTERNS = (
    ("AC_DOWNLOAD_PS_IWR", re.compile(r"(?i)\b(?:invoke-webrequest|iwr|wget|curl)\b.*(?:https?|ftp)://")),
    ("AC_DOWNLOAD_PS_WEBCLIENT", re.compile(r"(?i)\b(?:downloadstring|downloadfile)\b")),
    ("AC_DOWNLOAD_CERTUTIL", re.compile(r"(?i)\bcertutil(?:\.exe)?\b.*(?<!\w)-urlcache\b")),
    ("AC_DOWNLOAD_BITS", re.compile(r"(?i)\bbitsadmin(?:\.exe)?\b.*(?<!\w)/transfer\b")),
    ("AC_DOWNLOAD_CURL", re.compile(r"(?i)\bcurl(?:\.exe)?\b.*(?:\s-o\b|\s--output\b)")),
)
STAGER_PATTERNS = (
    ("AC_STAGE_BASE64_DECODE", re.compile(r"(?i)(?:frombase64string|certutil[^\r\n]*-decode|base64\s+-d)")),
    ("AC_STAGE_ARCHIVE_EXTRACT", re.compile(r"(?i)\b(?:expand|tar|7z|winrar|unzip)(?:\.exe)?\b")),
    ("AC_STAGE_WRITE_FILE", re.compile(r"(?i)(?:out-?file|set-?content|writeallbytes|adodb\.stream|>\s*[^&|]+)")),
)
ROLE_PRIORITY = ("downloader", "stager", "linker", "launcher")
ROLE_RATIONALES = {
    "downloader": "The shortcut contains an explicit retrieval action together with a remote URL.",
    "stager": "The shortcut decodes, extracts, or writes an intermediate artifact in a multi-step command.",
    "linker": "The shortcut hands control to a companion artifact or remote resource through a proxy or interpreter.",
    "launcher": "The shortcut exposes an executable target or command but no more specific role is supported.",
}
OBFUSCATION_PATTERNS = (
    ("OBF_CARET", re.compile(r"(?i)[a-z0-9]\^[a-z0-9]")),
    ("OBF_ENV_FRAGMENT", re.compile(r"(?i)(?:%[a-z0-9_]{1,4}%){3,}")),
    ("OBF_LONG_WHITESPACE", re.compile(r"[ \t]{20,}")),
    ("OBF_CHAR_CONCAT", re.compile(r"(?i)(?:\+'[^']{0,3}'|'[^']{0,3}'\+){3,}")),
    ("OBF_CMD_DELAYED_EXPANSION", re.compile(r"(?i)![a-z0-9_]+:~[-0-9,]+!")),
    ("OBF_HTML_ENTITY", re.compile(r"(?i)(?:&#(?:x[0-9a-f]+|\d+);){2,}")),
    ("OBF_UNICODE_ESCAPE", re.compile(r"(?i)(?:\\u[0-9a-f]{4}){3,}")),
)


def _shannon(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 3)


def _text(value: Any) -> str:
    if isinstance(value, dict):
        if isinstance(value.get("text"), str):
            return value["text"]
    return value if isinstance(value, str) else ""


def _collect_text(result: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for name, value in result.get("string_data", {}).items():
        text = _text(value)
        if text:
            fields[f"string_data.{name}"] = text

    link_info = result.get("link_info") or {}
    for name in ("local_base_path_unicode", "local_base_path", "common_path_suffix_unicode", "common_path_suffix"):
        text = _text(link_info.get(name))
        if text:
            fields[f"link_info.{name}"] = text
    network = link_info.get("network") or {}
    for name in ("net_name_unicode", "net_name", "device_name_unicode", "device_name"):
        text = _text(network.get(name))
        if text:
            fields[f"link_info.network.{name}"] = text

    for index, item in enumerate((result.get("link_target_id_list") or {}).get("items", [])):
        strings = item.get("strings", [])
        if strings:
            fields[f"id_list.items[{index}]"] = " ".join(strings)
    for index, block in enumerate(result.get("extra_data", [])):
        strings = block.get("strings", [])
        if strings:
            fields[f"extra_data[{index}]"] = " ".join(strings)
        if block.get("type") == "EnvironmentVariableDataBlock":
            for name in ("target_unicode", "target_ansi"):
                text = _text(block.get(name))
                if text:
                    fields[f"extra_data[{index}].environment_{name}"] = text
    return fields


def _join_target_path(base: str, suffix: str) -> str:
    """Join LinkInfo components without repeating an overlapping path segment."""
    base = base.strip().rstrip("\\/")
    suffix = suffix.strip()
    if not base:
        return suffix
    if not suffix:
        return base

    # Do not invent a hybrid path when malformed LinkInfo contains two roots.
    if re.match(r"(?i)^[a-z]:[\\/]", suffix) or suffix.startswith("\\\\"):
        return suffix

    suffix_relative = suffix.lstrip("\\/")
    base_parts = [part for part in re.split(r"[\\/]+", base) if part]
    suffix_parts = [part for part in re.split(r"[\\/]+", suffix_relative) if part]
    overlap = 0
    for count in range(min(len(base_parts), len(suffix_parts)), 0, -1):
        if [part.casefold() for part in base_parts[-count:]] == [
            part.casefold() for part in suffix_parts[:count]
        ]:
            overlap = count
            break
    remainder = suffix_parts[overlap:]
    return base if not remainder else base + "\\" + "\\".join(remainder)


def _environment_target_with_source(fields: dict[str, str]) -> tuple[str, str]:
    for name, value in fields.items():
        if name.startswith("extra_data[") and ".environment_target_unicode" in name:
            return value, name
    for name, value in fields.items():
        if name.startswith("extra_data[") and ".environment_target_ansi" in name:
            return value, name
    return "", ""


def _target_path_with_source(fields: dict[str, str], prefer_environment: bool = False) -> tuple[str, str]:
    if prefer_environment:
        environment_target = _environment_target_with_source(fields)
        if environment_target[0]:
            return environment_target

    suffix = fields.get("link_info.common_path_suffix_unicode") or fields.get(
        "link_info.common_path_suffix", ""
    )
    local_base = fields.get("link_info.local_base_path_unicode") or fields.get(
        "link_info.local_base_path", ""
    )
    if local_base:
        source = (
            "link_info.local_base_path_unicode"
            if fields.get("link_info.local_base_path_unicode")
            else "link_info.local_base_path"
        )
        return _join_target_path(local_base, suffix), source

    network_base = (
        fields.get("link_info.network.net_name_unicode")
        or fields.get("link_info.network.net_name")
        or fields.get("link_info.network.device_name_unicode")
        or fields.get("link_info.network.device_name")
        or ""
    )
    if network_base:
        source = next(
            name
            for name in (
                "link_info.network.net_name_unicode",
                "link_info.network.net_name",
                "link_info.network.device_name_unicode",
                "link_info.network.device_name",
            )
            if fields.get(name)
        )
        return _join_target_path(network_base, suffix), source

    # EnvironmentVariableDataBlock stores a target path, unlike the similarly
    # shaped IconEnvironmentDataBlock, which must never be promoted as a target.
    environment_target = _environment_target_with_source(fields)
    if environment_target[0]:
        return environment_target

    # Preserve LinkInfo > EnvironmentVariableDataBlock > StringData > IDList
    # priority when no LinkInfo base exists.
    if fields.get("string_data.relative_path"):
        return fields["string_data.relative_path"], "string_data.relative_path"
    if suffix:
        source = (
            "link_info.common_path_suffix_unicode"
            if fields.get("link_info.common_path_suffix_unicode")
            else "link_info.common_path_suffix"
        )
        return suffix, source
    for name, value in fields.items():
        if name.startswith("id_list.") and re.search(r"(?i)(?:[a-z]:\\|\\\\|\.(?:exe|dll|lnk|ps1|vbs|js)\b)", value):
            return value, name
    return "", ""


def _canonicalize_command(text: str) -> str:
    value = text.replace("\x00", "")
    value = re.sub(r"\^(?=[A-Za-z0-9])", "", value)
    value = re.sub(r"[ \t\r\n]+", " ", value).strip()
    value = re.sub(r"%([^%]+)%", lambda match: f"%{match.group(1).upper()}%", value)
    return value


def _decode_base64_candidates(command: str) -> list[dict[str, Any]]:
    decoded: list[dict[str, Any]] = []
    for match in BASE64_RE.finditer(command):
        token = match.group(0)
        if len(token) > 8192:
            continue
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        raw_truncated = len(raw) > 4096
        if len(raw) > 4096:
            raw = raw[:4096]
        candidates = []
        for encoding in ("utf-8", "utf-16-le"):
            try:
                text = raw.decode(encoding, errors="strict").strip("\x00")
            except UnicodeDecodeError:
                continue
            if text and sum(ch.isprintable() for ch in text) / len(text) >= 0.85:
                candidates.append((encoding, text))
        if candidates:
            encoding, text = max(candidates, key=lambda item: len(item[1]))
            decoded.append(
                {
                    "offset": match.start(),
                    "encoded_length": len(token),
                    "encoding": encoding,
                    "decoded_preview": text[:2048],
                    "truncated": raw_truncated or len(text) > 2048,
                }
            )
    return decoded


def _command_layers(canonical: dict[str, Any]) -> list[dict[str, Any]]:
    layers = [
        {
            "source_field": "canonical.combined_command",
            "command": canonical.get("behavior_command", canonical["combined_command"]),
            "urls": canonical.get("direct_urls", canonical["urls"]),
            "unc_paths": canonical.get("direct_unc_paths", canonical["unc_paths"]),
            "executables": canonical.get("direct_executables", canonical["executables"]),
        }
    ]
    for item in canonical.get("decoded_base64", []):
        preview = item.get("behavior_preview") or item.get("decoded_preview", "")
        if preview:
            layers.append(
                {
                    "source_field": item.get("source_field", "canonical.decoded_base64[].decoded_preview"),
                    "command": preview,
                    "urls": item.get("urls", []),
                    "unc_paths": item.get("unc_paths", []),
                    "executables": item.get("executables", []),
                }
            )
    return layers


def _execution_chain(layers: list[dict[str, Any]], target: str) -> list[dict[str, Any]]:
    stages: list[dict[str, Any]] = []
    target_program = ntpath.basename(target).lower() if target else ""
    if target_program and EXECUTABLE_RE.search(" " + target_program):
        stages.append({"index": 0, "role": "launcher", "program": target_program, "source_fields": ["target_path"]})
    seen = {target_program} if target_program else set()
    for layer in layers:
        for match in EXECUTABLE_RE.finditer(layer["command"]):
            program = match.group(1).lower()
            if program not in seen:
                stages.append(
                    {
                        "index": len(stages),
                        "role": "launcher",
                        "program": program,
                        "source_fields": [layer["source_field"]],
                        "offset": match.start(1),
                    }
                )
                seen.add(program)
    return stages


def _classify_attack_chain(canonical: dict[str, Any], detection: dict[str, Any], parse: dict[str, Any]) -> dict[str, Any]:
    layers = _command_layers(canonical)
    urls = canonical["urls"]
    target = canonical["target_path"]
    stages = _execution_chain(layers, target)
    evidence: list[dict[str, Any]] = []
    roles: list[str] = []

    download_hits = []
    for layer in layers:
        for rule_id, pattern in DOWNLOAD_PATTERNS:
            match = pattern.search(layer["command"])
            if match and layer["urls"]:
                download_hits.append(rule_id)
                evidence.append(
                    {
                        "rule_id": rule_id,
                        "source_field": layer["source_field"],
                        "observed": match.group(0)[:160],
                        "explanation": "Explicit retrieval verb appears with a remote URL",
                        "attack_candidates": ["T1105"],
                    }
                )
    if download_hits:
        roles.append("downloader")
        resource_sources = {
            url: layer["source_field"] for layer in layers for url in layer["urls"]
        }
        for url in urls:
            stages.append(
                {
                    "index": len(stages),
                    "role": "downloader",
                    "resource": url,
                    "source_fields": [resource_sources.get(url, "canonical.combined_command")],
                }
            )

    stager_hits = []
    for layer in layers:
        for rule_id, pattern in STAGER_PATTERNS:
            match = pattern.search(layer["command"])
            if match:
                stager_hits.append(rule_id)
                evidence.append(
                    {
                        "rule_id": rule_id,
                        "source_field": layer["source_field"],
                        "observed": match.group(0)[:160],
                        "explanation": "Command decodes, extracts, or writes an intermediate artifact",
                        "attack_candidates": ["T1140"],
                    }
                )
    if stager_hits and (len(stages) >= 2 or download_hits):
        roles.append("stager")
        stages.append(
            {
                "index": len(stages),
                "role": "stager",
                "source_fields": list(
                    dict.fromkeys(item["source_field"] for item in evidence if item["rule_id"] in stager_hits)
                ),
            }
        )

    programs = {stage.get("program") for stage in stages if stage.get("program")}
    companion_matches = [
        (match.group(1), layer["source_field"])
        for layer in layers
        for match in EXECUTABLE_RE.finditer(layer["command"])
        if match.group(1).lower() not in LOLBINS
    ]
    companion_refs = [value for value, _ in companion_matches]
    indirect = bool(programs.intersection(INDIRECT_EXECUTORS))
    remote_layers = [
        layer
        for layer in layers
        if layer["urls"]
        and re.search(r"(?i)\b(?:mshta|rundll32|regsvr32|wscript|cscript)(?:\.exe)?\b", layer["command"])
    ]
    remote_execution = bool(remote_layers)
    if (indirect and companion_refs) or remote_execution:
        roles.append("linker")
        linker_sources = list(
            dict.fromkeys(
                [source for _, source in companion_matches]
                + [layer["source_field"] for layer in remote_layers]
            )
        )
        evidence.append(
            {
                "rule_id": "AC_LINK_INDIRECT_HANDOFF",
                "source_field": linker_sources[0],
                "source_fields": linker_sources,
                "observed": ", ".join(companion_refs[:5] or urls[:3]),
                "explanation": "A proxy/interpreter hands control to a companion or remote resource",
                "attack_candidates": ["T1218"],
            }
        )
    if stages:
        roles.append("launcher")
    roles = list(dict.fromkeys(roles))
    primary = next((role for role in ROLE_PRIORITY if role in roles), "unknown")
    if primary == "unknown":
        confidence = "low"
    elif parse.get("partial"):
        confidence = "medium"
    elif evidence or primary == "launcher":
        confidence = "high" if evidence else "medium"
    else:
        confidence = "low"

    role_evidence_ids = {
        "downloader": list(dict.fromkeys(download_hits)),
        "stager": list(dict.fromkeys(stager_hits)) if "stager" in roles else [],
        "linker": ["AC_LINK_INDIRECT_HANDOFF"] if "linker" in roles else [],
        "launcher": [],
    }
    role_assessments = []
    for role in ROLE_PRIORITY:
        supported = role in roles
        if not supported:
            role_confidence = "none"
        elif parse.get("partial"):
            role_confidence = "medium"
        elif role == "launcher":
            role_confidence = "medium"
        else:
            role_confidence = "high"
        role_assessments.append(
            {
                "role": role,
                "status": "supported" if supported else "not_observed",
                "confidence": role_confidence,
                "evidence_rule_ids": role_evidence_ids[role],
                "rationale": ROLE_RATIONALES[role],
            }
        )

    dependency_references = list(
        dict.fromkeys(canonical["urls"] + canonical["unc_paths"] + companion_refs)
    )
    return {
        "schema_version": "1.1",
        "classification_method": "bounded_static_intent_rules",
        "primary_selection_order": list(ROLE_PRIORITY),
        "primary_role": primary,
        "secondary_roles": [role for role in roles if role != primary],
        "confidence": confidence,
        "role_assessments": role_assessments,
        "stages": stages,
        "evidence": evidence,
        "intrinsic_assessment": {
            "scope": "lnk_static_content_only",
            "label": detection["verdict"],
            "score": detection["score"],
            "reasons": [item["rule_id"] for item in detection["indicators"]],
            "uses_associated_payload_verdict": False,
        },
        "dependency_context": {
            "references": dependency_references,
            "reference_count": len(dependency_references),
            "assessment_status": "not_assessed",
            "associated_payload_verdict": None,
            "associated_payload_verdict_source": None,
            "affects_intrinsic_assessment": False,
        },
        "unresolved_reason": None if roles else "no_role_specific_action_observed",
        "limitations": ["static_only", "targets_and_resources_not_accessed"] + (["partial_parse"] if parse.get("partial") else []),
    }


def _detect(result: dict[str, Any], canonical: dict[str, Any]) -> dict[str, Any]:
    layers = _command_layers(canonical)
    source_name = result.get("source", {}).get("name") or ""
    indicators: list[dict[str, Any]] = []

    def add(rule_id: str, score: int, description: str, evidence: Any) -> None:
        indicators.append({"rule_id": rule_id, "score": score, "description": description, "evidence": evidence})

    programs = set(canonical["executables"])
    lolbins = sorted(programs.intersection(LOLBINS))
    if lolbins:
        add(
            "DET_LOLBIN_INVOCATION",
            8,
            "Shortcut invokes a commonly abused native binary",
            {
                "programs": lolbins,
                "source_fields": list(
                    dict.fromkeys(
                        layer["source_field"]
                        for layer in layers
                        if set(layer["executables"]).intersection(lolbins)
                    )
                ),
            },
        )
    retrieval_layers = [
        layer
        for layer in layers
        if layer["urls"] and any(pattern.search(layer["command"]) for _, pattern in DOWNLOAD_PATTERNS)
    ]
    if retrieval_layers:
        add(
            "DET_EXPLICIT_REMOTE_RETRIEVAL",
            30,
            "Explicit retrieval action and remote URL occur together",
            {
                "urls": list(dict.fromkeys(url for layer in retrieval_layers for url in layer["urls"]))[:5],
                "source_fields": [layer["source_field"] for layer in retrieval_layers],
            },
        )
    remote_interpreters = sorted(programs.intersection({"mshta.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe"}))
    if remote_interpreters and canonical["urls"]:
        add(
            "DET_REMOTE_INTERPRETER",
            30,
            "A script/proxy execution binary receives a remote URL",
            {
                "programs": remote_interpreters,
                "urls": canonical["urls"][:5],
                "source_fields": [layer["source_field"] for layer in layers if layer["urls"]],
            },
        )
    rundll_layer = next(
        (layer for layer in layers if re.search(r"(?i)\brundll32(?:\.exe)?\b.*(?:shellexec_rundll|\.(?:dll|cpl|com)\b)", layer["command"])),
        None,
    )
    if rundll_layer:
        add("DET_RUNDLL32_PROXY_EXECUTION", 22, "rundll32 hands execution to a library, control-panel item, or COM artifact", {"source_field": rundll_layer["source_field"]})
    cmd_start_layer = next(
        (layer for layer in layers if re.search(r"(?i)\bcmd(?:\.exe)?\b.*(?:/c|/q\s+/c).*\bstart\b.*\.(?:exe|com|scr|dll|cpl|bat|cmd|ps1|vbs|js)\b", layer["command"])),
        None,
    )
    if cmd_start_layer:
        add("DET_CMD_START_HANDOFF", 22, "cmd /c starts a companion executable or script", {"source_field": cmd_start_layer["source_field"]})
    operator_counts = [
        (
            len(re.findall(r"(?:&&|\|\||(?<![&])&(?![&])|(?<![|])\|(?![|])|;)", layer["command"])),
            layer["source_field"],
        )
        for layer in layers
    ]
    control_operators, operator_source = max(operator_counts, default=(0, "canonical.combined_command"))
    if programs.intersection({"cmd.exe", "powershell.exe", "pwsh.exe"}) and control_operators >= 2:
        add(
            "DET_MULTI_STAGE_COMMAND_CHAIN",
            12,
            "Interpreter command contains multiple chained operations",
            {"operator_count": control_operators, "source_field": operator_source},
        )
    staging_layer = next((layer for layer in layers if re.search(r"(?i)\b(?:attrib|xcopy|findstr|for\s+/r|set\s*/p|out-?file|set-?content|writeallbytes|downloadstring|frombase64string)\b", layer["command"])), None)
    if staging_layer:
        add("DET_STAGING_OPERATIONS", 18, "Command manipulates, extracts, or writes a staged artifact", {"source_field": staging_layer["source_field"]})
    recycle_layer = next(
        (
            layer
            for layer in layers
            if re.search(r"(?i)\brec(?:y|ÿ)cl(?:e|ê)r(?:\.bin)?[\\/]", layer["command"])
            and re.search(r"(?i)\.(?:exe|com|scr|dll|cpl|bat|cmd|vbs|js)\b", layer["command"])
        ),
        None,
    )
    if recycle_layer:
        add("DET_RECYCLE_BIN_EXECUTION", 25, "Executable content is launched from a recycle-bin-like directory", {"source_field": recycle_layer["source_field"]})
    temp_layer = next(
        (
            layer
            for layer in layers
            if re.search(r"(?i)(?:%temp%|\$env:temp|\\appdata\\local\\temp\\)", layer["command"])
            and re.search(r"(?i)\b(?:start|copy|xcopy|out-file|set-content|writeallbytes|-outfile|-decode)\b", layer["command"])
        ),
        None,
    )
    if temp_layer:
        add("DET_TEMP_STAGING", 15, "Command writes to or launches content from a temporary directory", {"source_field": temp_layer["source_field"]})
    hidden_layer = next((layer for layer in layers if re.search(r"(?i)(?:-windowstyle\s+hidden|-w\s+hidden|/b\b|vbhide)", layer["command"])), None)
    if hidden_layer:
        add("DET_HIDDEN_EXECUTION", 12, "Command requests hidden or background execution", {"source_field": hidden_layer["source_field"]})
    if canonical["decoded_base64"]:
        add("DET_ENCODED_COMMAND", 15, "Command contains decodable Base64 text", canonical["decoded_base64"][:3])
    if canonical["obfuscation"]:
        add("DET_COMMAND_OBFUSCATION", min(20, 5 * len(canonical["obfuscation"])), "Command matches obfuscation patterns", canonical["obfuscation"])

    overlay = result.get("overlay")
    if overlay and not overlay.get("all_zero"):
        magic = overlay.get("magic_hex", "").lower()
        overlay_score = 40 if magic.startswith(("4d5a", "504b0304")) else 30
        add(
            "DET_POST_TERMINAL_OVERLAY",
            overlay_score,
            "Non-zero data follows the LNK TerminalBlock",
            {"size": overlay["size"], "entropy": overlay["entropy"], "magic_hex": magic},
        )

    error_anomalies = [a for a in result.get("anomalies", []) if a.get("severity") == "error"]
    if error_anomalies:
        add("DET_STRUCTURAL_ANOMALY", min(20, 5 + 3 * len(error_anomalies)), "One or more structural errors required recovery", [a["code"] for a in error_anomalies])
    history_mismatch = next(
        (anomaly for anomaly in result.get("anomalies", []) if anomaly.get("code") == "TARGET_HISTORY_MISMATCH"),
        None,
    )
    if history_mismatch:
        add(
            "DET_TARGET_HISTORY_MISMATCH",
            10,
            "Stored historical target differs from the current LinkInfo target",
            history_mismatch.get("evidence", {}),
        )
    if re.search(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|jpg|png|txt)\.lnk$", source_name):
        add("DET_DOUBLE_EXTENSION", 20, "Filename uses a document/image extension before .lnk", source_name)

    icon = canonical.get("icon_location", "")
    target = canonical["target_path"]
    if icon and target:
        icon_ext = os.path.splitext(icon.lower())[1]
        target_ext = os.path.splitext(target.lower())[1]
        if icon_ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png"} and target_ext in {".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js"}:
            add("DET_ICON_TARGET_MISMATCH", 20, "Document-like icon conflicts with executable target", {"icon": icon, "target": target})

    score = min(100, sum(item["score"] for item in indicators))
    verdict = "high_risk" if score >= 60 else "suspicious" if score >= 30 else "undetermined"
    return {
        "schema_version": "1.0",
        "score": score,
        "verdict": verdict,
        "indicators": indicators,
        "calibration": "heuristic score; not a malware probability",
        "limitations": ["static_only", "no_associated_payload_verdict", "requires_benign_false_positive_evaluation"],
    }


def enrich_analysis(result: dict[str, Any]) -> dict[str, Any]:
    fields = _collect_text(result)
    prefer_environment = "PreferEnvironmentPath" in (result.get("header") or {}).get("link_flags", [])
    target, target_source = _target_path_with_source(fields, prefer_environment=prefer_environment)
    arguments = fields.get("string_data.command_line_arguments", "")
    combined = " ".join(part for part in (target, arguments) if part).strip()
    normalized = _canonicalize_command(combined)
    dequoted = html.unescape(normalized.replace('"', ""))
    behavior_command = "".join(
        character for character in unicodedata.normalize("NFKD", dequoted) if not unicodedata.combining(character)
    )
    urls = list(dict.fromkeys(match.rstrip(".,);") for match in URL_RE.findall(behavior_command)))
    unc_paths = list(dict.fromkeys(UNC_RE.findall(behavior_command)))
    executables = list(dict.fromkeys(match.group(1).lower() for match in EXECUTABLE_RE.finditer(" " + behavior_command)))
    if target:
        target_program = os.path.basename(target.replace("/", "\\")).lower()
        if re.fullmatch(r"[a-z0-9_.-]+\.(?:exe|com|scr|dll|cpl|bat|cmd|ps1|vbs|vbe|wsf|wsh|js|jse|hta|msi|chm|jar)", target_program, re.I):
            executables.insert(0, target_program)
            executables = list(dict.fromkeys(executables))

    obfuscation = []
    for rule_id, pattern in OBFUSCATION_PATTERNS:
        matches = [match.group(0)[:120] for match in pattern.finditer(combined)]
        if matches:
            obfuscation.append({"rule_id": rule_id, "count": len(matches), "examples": matches[:5]})
    decoded_base64 = _decode_base64_candidates(combined)
    if decoded_base64:
        obfuscation.append({"rule_id": "OBF_BASE64", "count": len(decoded_base64), "examples": [item["decoded_preview"][:120] for item in decoded_base64[:3]]})

    direct_urls = list(urls)
    direct_unc_paths = list(unc_paths)
    direct_executables = list(executables)
    for index, item in enumerate(decoded_base64):
        decoded_normalized = _canonicalize_command(item["decoded_preview"])
        decoded_dequoted = html.unescape(decoded_normalized.replace('"', ""))
        decoded_behavior = "".join(
            character
            for character in unicodedata.normalize("NFKD", decoded_dequoted)
            if not unicodedata.combining(character)
        )
        item_urls = list(dict.fromkeys(match.rstrip(".,);") for match in URL_RE.findall(decoded_behavior)))
        item_unc_paths = list(dict.fromkeys(UNC_RE.findall(decoded_behavior)))
        item_executables = list(
            dict.fromkeys(match.group(1).lower() for match in EXECUTABLE_RE.finditer(" " + decoded_behavior))
        )
        item.update(
            {
                "source_field": f"canonical.decoded_base64[{index}].decoded_preview",
                "behavior_preview": decoded_behavior,
                "urls": item_urls,
                "unc_paths": item_unc_paths,
                "executables": item_executables,
            }
        )
        urls.extend(item_urls)
        unc_paths.extend(item_unc_paths)
        executables.extend(item_executables)
    urls = list(dict.fromkeys(urls))
    unc_paths = list(dict.fromkeys(unc_paths))
    executables = list(dict.fromkeys(executables))

    canonical = {
        "target_path": target,
        "target_path_source": target_source,
        "arguments_raw": arguments,
        "combined_command": normalized,
        "behavior_command": behavior_command,
        "icon_location": fields.get("string_data.icon_location", ""),
        "relative_path": fields.get("string_data.relative_path", ""),
        "working_dir": fields.get("string_data.working_dir", ""),
        "urls": urls,
        "unc_paths": unc_paths,
        "executables": executables,
        "direct_urls": direct_urls,
        "direct_unc_paths": direct_unc_paths,
        "direct_executables": direct_executables,
        "decoded_base64": decoded_base64,
        "obfuscation": obfuscation,
        "command_entropy": _shannon(normalized),
        "source_fields": fields,
    }
    result["canonical"] = canonical
    result["detection"] = _detect(result, canonical)
    result["attack_chain"] = _classify_attack_chain(canonical, result["detection"], result.get("parse", {}))
    return result
