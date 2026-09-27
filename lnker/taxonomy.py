"""Evidence-preserving observations for the paper's three taxonomy dimensions."""

from __future__ import annotations

import ntpath
import re
import unicodedata
from collections.abc import Mapping
from typing import Any


MAX_FIELD_CHARS = 65536
MAX_TEXT_FIELDS = 128
MAX_EXAMPLES = 8
INTERPRETERS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"})
NATIVE_PROXIES = frozenset({
    "rundll32.exe", "regsvr32.exe", "msiexec.exe", "installutil.exe", "regasm.exe",
    "regsvcs.exe", "forfiles.exe", "pcalua.exe", "control.exe", "wmic.exe",
    "msbuild.exe", "cmstp.exe", "odbcconf.exe", "regsvr32.exe",
})
NATIVE_UTILITIES = frozenset({"certutil.exe", "bitsadmin.exe", "schtasks.exe", "reg.exe", "attrib.exe"})
OFFICE_HOSTS = {"winword.exe": "word", "excel.exe": "spreadsheet", "powerpnt.exe": "presentation"}
DOCUMENT_EXTENSIONS = {
    ".doc": "word", ".docx": "word", ".docm": "word", ".dot": "word", ".dotm": "word",
    ".xls": "spreadsheet", ".xlsx": "spreadsheet", ".xlsm": "spreadsheet", ".xlsb": "spreadsheet",
    ".ppt": "presentation", ".pptx": "presentation", ".pptm": "presentation",
    ".pdf": "pdf", ".txt": "text", ".rtf": "text", ".jpg": "image", ".jpeg": "image",
    ".png": "image", ".gif": "image", ".bmp": "image",
}
ICON_PROVIDERS = {**OFFICE_HOSTS, "acrobat.exe": "pdf", "acrord32.exe": "pdf", "foxitreader.exe": "pdf"}
POWERSHELL_ALIASES = {
    "iex": "Invoke-Expression", "iwr": "Invoke-WebRequest", "irm": "Invoke-RestMethod",
    "cp": "Copy-Item", "mv": "Move-Item", "cat": "Get-Content", "gc": "Get-Content",
    "sc": "Set-Content", "saps": "Start-Process", "start": "Start-Process",
}
ENVIRONMENT_RE = re.compile(r"%([^%\r\n]{1,128})%|\$env:([A-Za-z_][A-Za-z0-9_]*)|\$\{env:([^}\r\n]{1,128})\}", re.I)
BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
HIDDEN_FORMAT_CONTROLS = frozenset("\u00ad\u200b\u200c\u200d\u2060\ufeff")
DOCUMENT_HINT_RE = re.compile(
    r"(?i)\.(?:docx?|docm|xlsx?|xlsm|pptx?|pptm|pdf|rtf|txt|jpg|png)(?=\W|$)"
    r"|\b(?:pdf\s+(?:document|file)|(?:microsoft\s+)?word\s+document|excel\s+(?:spreadsheet|workbook)|powerpoint\s+presentation)\b"
)
ACTION_UTILITIES = frozenset({"reg", "schtasks", "wmic", "systeminfo", "hostname", "whoami", "tasklist", "ipconfig"})
REGISTRY_KEY_RE = re.compile(r"(?i)^(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG):?[\\/]")
PERSISTENCE_CLASSES = frozenset({"__eventfilter", "commandlineeventconsumer", "activescripteventconsumer", "__filtertoconsumerbinding"})
POWERSHELL_PREFIX = r"(?i)^\s*(?:(?:-(?:noprofile|nop|nologo|noninteractive|noni|sta|mta)\s+)|(?:-(?:windowstyle|w|executionpolicy|ep)\s+[^\s\"']+\s+))*"


def _tokens(command: str) -> list[str]:
    return [match.group(0) for match in re.finditer(r'''"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+''', command)][:256]


def _bare(token: str) -> str:
    return token.strip('"\'').casefold()


def _segments(command: str, shell: str) -> list[tuple[int, str]]:
    """Locate simple command boundaries while preserving quoted literals."""
    if not shell:
        return [(0, command)]
    quote = ""
    start = 0
    index = 0
    parts = []
    while index < len(command) and len(parts) < 64:
        char = command[index]
        if char == ("^" if shell == "cmd" else "`"):
            index += 2
            continue
        if char == '"' or (shell == "powershell" and char == "'"):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
        if not quote and (char in "&|" or shell == "powershell" and char == ";"):
            parts.append((start, command[start:index]))
            start = index + 1
        index += 1
    if len(parts) < 64:
        parts.append((start, command[start:]))
    return parts


def _script_argument(program: str, arguments: str) -> tuple[str, str, int] | None:
    if program == "cmd.exe":
        match = re.match(r'(?i)\s*(?:(?:/[dqasu]|/[efv]:(?:on|off))\s+)*(/[ck])(?:\s+|(?="))', arguments)
        shell = "cmd"
    elif program in {"powershell.exe", "pwsh.exe"}:
        match = re.match(POWERSHELL_PREFIX + r"-(?:command|c)\s+", arguments)
        shell = "powershell"
    else:
        return None
    if not match:
        return None
    offset = match.end()
    script = arguments[offset:].strip()
    if len(script) >= 2 and script[0] == script[-1] == '"':
        script = script[1:-1]
        offset += 1
    return shell, script, offset


def _action_layers(canonical: dict[str, Any], invocation: dict[str, Any]) -> list[dict[str, Any]]:
    arguments = _text(canonical.get("arguments_raw"))[:MAX_FIELD_CHARS]
    target = _text(canonical.get("target_path"))
    program = invocation["target_program"]
    layers = []
    if invocation["category"] == "interpreter":
        wrapper = _script_argument(program, arguments)
        if wrapper:
            shell, script, offset = wrapper
            layers.append({"shell": shell, "command": script, "source_field": "canonical.arguments_raw", "offset": offset})
        if program in {"powershell.exe", "pwsh.exe"}:
            encoded = re.match(POWERSHELL_PREFIX + r"-(?:encodedcommand|enc)\s+([A-Za-z0-9+/]+={0,2})(?=\s|$)", arguments)
            if encoded:
                expected_offset = len(target) + 1 + encoded.start(1)
                for index, item in enumerate((canonical.get("decoded_base64") or [])[:128]):
                    if item.get("offset") == expected_offset:
                        layers.append({"shell": "powershell", "command": _text(item.get("decoded_preview"))[:MAX_FIELD_CHARS], "source_field": f"canonical.decoded_base64[{index}].decoded_preview", "offset": 0})
    elif ntpath.splitext(program)[0] in ACTION_UTILITIES and invocation["category"] != "remote_resource":
        layers.append({"shell": "", "command": program + " " + arguments, "source_field": "canonical.arguments_raw", "offset": 0, "target_supplies_program": True})
    return layers


def _command_action_observations(canonical: dict[str, Any], invocation: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for layer in _action_layers(canonical, invocation):
        for offset, segment in _segments(layer["command"], layer["shell"]):
            tokens = _tokens(segment)
            if not tokens:
                continue
            command = ntpath.splitext(ntpath.basename(tokens[0].strip('"')))[0].casefold()
            args = [_bare(token) for token in tokens[1:]]
            action = None
            rule = None
            detail: dict[str, Any] = {}
            registry_key = next((arg for arg in args if REGISTRY_KEY_RE.match(arg)), None)
            if command == "reg" and args:
                if args[0] == "query" and registry_key:
                    action, rule = "query", "TX_CTX_REGISTRY_ACTION"
                elif args[0] in {"add", "delete", "copy", "load", "unload", "restore"} and registry_key:
                    action, rule = "modification_request", "TX_CTX_REGISTRY_ACTION"
                elif args[0] == "import" and len(args) >= 2 and args[1].endswith(".reg"):
                    action, rule = "modification_request", "TX_CTX_REGISTRY_ACTION"
                detail = {"verb": args[0], "registry_key": registry_key}
            elif layer["shell"] == "powershell" and registry_key:
                if command in {"get-itemproperty", "get-itempropertyvalue", "get-item", "get-childitem", "test-path"}:
                    action, rule = "query", "TX_CTX_REGISTRY_ACTION"
                elif command in {"set-itemproperty", "new-itemproperty", "remove-itemproperty", "new-item", "remove-item"}:
                    action, rule = "modification_request", "TX_CTX_REGISTRY_ACTION"
                detail = {"verb": command, "registry_key": registry_key}
            if command == "schtasks":
                mode = next((arg for arg in args if arg in {"/create", "/change", "/query"}), None)
                if mode:
                    action = "query" if mode == "/query" else "configuration_request"
                    rule = "TX_CTX_SCHEDULED_TASK_ACTION"
                    detail = {"verb": mode, "persistence_candidate": mode in {"/create", "/change"}}
            if command == "wmic":
                if any(args[index:index + 3] == ["process", "call", "create"] for index in range(max(0, len(args) - 2))):
                    action, rule = "process_creation_request", "TX_CTX_WMI_ACTION"
                    detail = {"persistence_candidate": False}
                elif "create" in args and any(arg in PERSISTENCE_CLASSES for arg in args) and any("root\\subscription" in arg or "root/subscription" in arg for arg in args):
                    action, rule = "subscription_configuration_request", "TX_CTX_WMI_ACTION"
                    detail = {"persistence_candidate": True, "classes": [arg for arg in args if arg in PERSISTENCE_CLASSES]}
            elif layer["shell"] == "powershell" and command in {"invoke-cimmethod", "invoke-wmimethod", "new-ciminstance", "set-wmiinstance"}:
                options = {args[index]: args[index + 1] for index in range(len(args) - 1) if args[index].startswith("-")}
                class_name = options.get("-classname", options.get("-class", ""))
                method = options.get("-methodname", options.get("-name", ""))
                namespace = options.get("-namespace", "").replace("/", "\\")
                if command in {"invoke-cimmethod", "invoke-wmimethod"} and class_name == "win32_process" and method == "create":
                    action, rule = "process_creation_request", "TX_CTX_WMI_ACTION"
                    detail = {"persistence_candidate": False}
                elif command in {"new-ciminstance", "set-wmiinstance"} and class_name in PERSISTENCE_CLASSES and namespace.rstrip("\\").endswith("root\\subscription"):
                    action, rule = "subscription_configuration_request", "TX_CTX_WMI_ACTION"
                    detail = {"persistence_candidate": True, "classes": [class_name]}
            inspection = command in {"systeminfo", "hostname", "whoami", "tasklist", "ipconfig"}
            inspection = inspection or (command == "wmic" and bool(args) and args[0] in {"bios", "computersystem", "os", "cpu", "process"} and any(arg in {"get", "list"} for arg in args))
            inspection = inspection or (layer["shell"] == "powershell" and command in {"get-computerinfo", "get-process"})
            if inspection and not rule:
                action, rule = "system_inspection_request", "TX_CTX_SYSTEM_INSPECTION"
                detail = {"sandbox_evasion_confirmed": False}
            if rule:
                observations.append({"rule_id": rule, "action": action, "program": command, "source_field": layer["source_field"], "offset_in_preview": offset + layer["offset"], "observed": segment.strip()[:256], **detail})
    return observations


def _payload_source_references(result: dict[str, Any], canonical: dict[str, Any]) -> list[dict[str, Any]]:
    references = []
    for url in (canonical.get("direct_urls") or [])[:64]:
        if isinstance(url, str):
            references.append({"kind": "remote_reference", "value": url[:512], "source_field": "canonical.direct_urls", "retrieval_observed": False})
    for index, layer in enumerate((canonical.get("decoded_base64") or [])[:128]):
        for url in (layer.get("urls") or [])[:16]:
            if isinstance(url, str):
                references.append({"kind": "remote_reference", "value": url[:512], "source_field": f"canonical.decoded_base64[{index}].urls", "retrieval_observed": False})
    seen = set()
    for token in _tokens(_text(canonical.get("arguments_raw"))[:MAX_FIELD_CHARS]):
        value = token.strip('"\'').strip("()")
        if re.match(r"(?i)^(?:https?|ftp)://", value):
            continue
        match = re.fullmatch(r"(?i)([^<>|;]+\.(?:exe|com|scr|dll|cpl|ps1|vbs|js|hta|bat|cmd|msi|docx?|docm|xlsx?|xlsm|pdf|zip|cab|bin|b64))(?:,[^\s]+)?", value)
        if match and match.group(1).casefold() not in seen:
            seen.add(match.group(1).casefold())
            references.append({"kind": "companion_reference_candidate", "value": match.group(1)[:512], "source_field": "canonical.arguments_raw", "artifact_accessed": False})
            if len(seen) >= 64:
                break
    overlay = result.get("overlay") or {}
    if overlay.get("size", 0) > 0 and not overlay.get("all_zero"):
        references.append({"kind": "embedded_data_candidate", "source_field": "overlay", "offset": overlay.get("offset"), "size": overlay["size"], "payload_type_verified": False})
    return references


def _text(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("text", "")
    return value if isinstance(value, str) else ""


def _program(target: str) -> str:
    name = ntpath.basename(target.strip().strip('"')).casefold()
    known = INTERPRETERS | NATIVE_PROXIES | NATIVE_UTILITIES | set(OFFICE_HOSTS)
    return name + ".exe" if name + ".exe" in known else name


def _first_token(command: str) -> str:
    match = re.match(r'\s*(?:"([^"]+)"|([^\s]+))', command)
    return (match.group(1) or match.group(2)) if match else ""


def normalize_command(
    command: str,
    *,
    environment: Mapping[str, str] | None = None,
    max_passes: int = 8,
    max_chars: int = MAX_FIELD_CHARS,
) -> dict[str, Any]:
    """Expand only caller-supplied variables into a bounded inspection preview."""
    if not isinstance(command, str):
        raise TypeError("command must be a string")
    if not 1 <= max_passes <= 32 or not 1 <= max_chars <= 1048576:
        raise ValueError("max_passes must be 1..32 and max_chars must be 1..1048576")
    if environment is not None and not isinstance(environment, Mapping):
        raise TypeError("environment must be a mapping of variable names to strings")
    supplied: dict[str, str] = {}
    for name, value in (environment or {}).items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise TypeError("environment keys and values must be strings")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_ ()-]{0,127}", name):
            raise ValueError(f"invalid environment variable name: {name!r}")
        if name.casefold() in supplied and supplied[name.casefold()] != value:
            raise ValueError("environment contains conflicting case-insensitive keys")
        supplied[name.casefold()] = value

    value = command[:max_chars]
    truncated = len(command) > max_chars
    seen = {value}
    expanded_names: set[str] = set()
    passes = 0
    cycle = False
    expansion_limit = False
    for _ in range(max_passes):
        parts: list[str] = []
        size = 0
        cursor = 0
        changed = False
        for match in ENVIRONMENT_RE.finditer(value):
            name = next(group for group in match.groups() if group is not None)
            replacement = supplied.get(name.casefold(), match.group(0))
            if name.casefold() in supplied:
                expanded_names.add(name.casefold())
                changed = True
            available = max_chars - size
            piece = value[cursor:match.start()] + replacement[:max_chars]
            parts.append(piece[:available])
            size += min(len(piece), available)
            cursor = match.end()
            if len(piece) > available or len(replacement) > max_chars:
                truncated = True
                expansion_limit = True
            if size >= max_chars:
                if cursor < len(value):
                    truncated = True
                    expansion_limit = True
                break
        tail = value[cursor:]
        if len(tail) > max_chars - size:
            truncated = True
            expansion_limit = True
        parts.append(tail[:max_chars - size])
        updated = "".join(parts)
        if not changed:
            break
        passes += 1
        if updated in seen:
            value = updated
            cycle = True
            break
        value = updated
        seen.add(value)
        if expansion_limit:
            break
    unresolved = sorted({next(group for group in match.groups() if group is not None).casefold() for match in ENVIRONMENT_RE.finditer(value)})
    first = _first_token(value)
    binary = _program(first)
    alias_candidates = []
    if binary in {"powershell.exe", "pwsh.exe"}:
        pattern = re.compile(r"(?i)(?:-(?:command|c)\s+|[;|&]\s*)([a-z][a-z0-9-]*)\b")
        for match in pattern.finditer(value):
            alias = match.group(1).casefold()
            if alias in POWERSHELL_ALIASES:
                alias_candidates.append({"token": match.group(1), "candidate": POWERSHELL_ALIASES[alias], "offset": match.start(1)})
            if len(alias_candidates) >= 32:
                break
    return {
        "preview": value,
        "input_length": len(command),
        "truncated": truncated,
        "environment_source": "caller_supplied" if environment is not None else "not_supplied",
        "expanded_variables": sorted(expanded_names),
        "unresolved_variables": unresolved,
        "passes": passes,
        "cycle_detected": cycle,
        "pass_limit_reached": bool(unresolved and not cycle and passes == max_passes),
        "expansion_limit_reached": expansion_limit,
        "initial_binary_candidate": binary,
        "alias_candidates": alias_candidates,
        "limitations": ["inspection_preview_not_executed", "host_environment_not_read", "not_a_shell_parser", "aliases_may_be_redefined", "quotes_and_script_expressions_not_evaluated"],
    }


def _invocation(target: str, target_source: str) -> dict[str, Any]:
    target = target.strip().strip('"')
    program = _program(target)
    ext = ntpath.splitext(target)[1].casefold()
    category = "unknown"
    paper_category = "unresolved"
    if re.match(r"(?i)^(?:https?|ftp)://", target):
        category, paper_category = "remote_resource", "other_invocation"
    elif program in INTERPRETERS:
        category, paper_category = "interpreter", "native_binary_invocation"
    elif program in NATIVE_PROXIES:
        category, paper_category = "native_proxy", "native_binary_invocation"
    elif program in NATIVE_UTILITIES:
        category, paper_category = "native_utility", "native_binary_invocation"
    elif program in OFFICE_HOSTS:
        category, paper_category = "office_application", "document_handler_invocation"
    elif ext in DOCUMENT_EXTENSIONS and DOCUMENT_EXTENSIONS[ext] in {"word", "spreadsheet", "presentation"}:
        category, paper_category = "office_document_handoff", "office_document_handoff"
    elif ext in {".exe", ".com", ".scr"}:
        category, paper_category = "executable_file_candidate", "direct_executable_candidate"
    elif ext in {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".py"}:
        category, paper_category = "script_file_handoff", "other_invocation"
    elif ext in DOCUMENT_EXTENSIONS:
        category, paper_category = "document_handoff", "other_invocation"
    elif ext in {".msi", ".msp", ".csproj", ".vbproj", ".proj", ".sln"}:
        category, paper_category = "installer_or_project_handoff", "other_invocation"
    native_name = program in INTERPRETERS | NATIVE_PROXIES | NATIVE_UTILITIES
    standard_path = bool(re.match(r"(?i)^(?:[a-z]:[\\/]windows|%(?:windir|systemroot)%)[\\/](?:system32|syswow64|sysnative)[\\/](?:windowspowershell[\\/]v1\.0[\\/])?[^\\/]+$", target))
    return {
        "category": category,
        "paper_category": paper_category,
        "target_program": program,
        "target_extension": ext,
        "source_fields": list(dict.fromkeys(["canonical.target_path", target_source])) if target_source else ["canonical.target_path"],
        "evidence_basis": "target_name_and_extension_only",
        "binary_identity": "standard_path_candidate" if native_name and standard_path else "basename_only_candidate" if native_name else "not_a_catalogued_native_binary",
        "standard_windows_path_hint": standard_path if native_name else False,
        "payload_maliciousness": "not_assessed",
        "execution_observed": False,
        "file_format_verified": False,
        "signature_verified": False,
    }


def _icon_kind(icon: str) -> str:
    path = re.sub(r",\s*-?\d+\s*$", "", icon).strip().strip('"')
    return ICON_PROVIDERS.get(_program(path), DOCUMENT_EXTENSIONS.get(ntpath.splitext(path)[1].casefold(), ""))


def enrich_taxonomy(
    result: dict[str, Any], *, environment: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Attach static taxonomy observations without changing scores or role verdicts."""
    canonical = result.get("canonical") or {}
    string_data = result.get("string_data") or {}
    header = result.get("header") or {}
    target = _text(canonical.get("target_path"))
    target_source = canonical.get("target_path_source") or "canonical.target_path"
    arguments = _text(canonical.get("arguments_raw", string_data.get("command_line_arguments")))
    relative = _text(canonical.get("relative_path", string_data.get("relative_path")))
    description = _text(string_data.get("name_string"))
    icon = _text(canonical.get("icon_location", string_data.get("icon_location")))
    source_name = _text((result.get("source") or {}).get("name"))
    invocation = _invocation(target[:MAX_FIELD_CHARS], target_source)
    features: list[dict[str, Any]] = []
    metrics: dict[str, Any] = {}

    def add(rule_id: str, dimension: str, description: str, sources: list[str], evidence: Any, *, review: bool = False, attack: tuple[str, ...] = ()) -> None:
        features.append({
            "rule_id": rule_id, "dimension": dimension, "description": description,
            "source_fields": list(dict.fromkeys(sources)), "evidence": evidence,
            "assessment": "requires_review" if review else "context_only",
            "attack_candidates": list(attack), "maliciousness": "not_assessed",
        })

    if invocation["category"] != "unknown":
        add("TX_EXEC_INVOCATION", "execution", "Recovered target identifies a candidate initial receiver of control.", [target_source], invocation)
    chain = result.get("attack_chain") or {}
    role_ids = [chain.get("primary_role"), *chain.get("secondary_roles", [])]
    actionable = [role for role in role_ids if role in {"downloader", "stager", "linker"}]
    if actionable:
        add("TX_EXEC_ATTACK_CHAIN_ROLE", "execution", "Existing static role rules identify a retrieval, staging, or handoff hypothesis.", ["attack_chain.primary_role", "attack_chain.secondary_roles", "attack_chain.evidence"], {"roles": actionable, "rule_ids": [item.get("rule_id") for item in chain.get("evidence", [])]})
    command_actions = _command_action_observations(canonical, invocation)
    for action in command_actions:
        add(action["rule_id"], "evasion", "Lexical command context exposes a requested action; successful execution and adversarial intent are unobserved.", ["canonical.target_path", action["source_field"]], action)
    payload_sources = _payload_source_references(result, canonical)
    if payload_sources:
        add("TX_CTX_PAYLOAD_SOURCE_REFERENCE", "execution", "Recovered text or trailing data provides possible payload-source context independently of attack-chain roles.", list(dict.fromkeys(item["source_field"] for item in payload_sources)), {"references": payload_sources, "affects_role_assignment": False})

    program = invocation["target_program"]
    indirect = invocation["category"] in {"interpreter", "native_proxy"}
    extension_match = re.search(r"(?i)\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|jpg|jpeg|png|txt|rtf|exe|scr)\.lnk$", source_name[:MAX_FIELD_CHARS])
    if extension_match:
        add("TX_DEC_DOUBLE_EXTENSION", "deception", "Shortcut filename contains another recognizable extension before .lnk.", ["source.name"], {"name": source_name[:256], "inner_extension": "." + extension_match.group(1).casefold()}, attack=("T1036",))
    icon_kind = _icon_kind(icon[:MAX_FIELD_CHARS])
    if icon_kind and indirect:
        add("TX_DEC_ICON_TARGET_HINT", "deception", "Document-associated icon metadata accompanies an interpreter or proxy target.", ["string_data.icon_location", target_source], {"icon_kind": icon_kind, "icon": icon[:256], "target_program": program}, review=True, attack=("T1036",))
    description_match = DOCUMENT_HINT_RE.search(description[:MAX_FIELD_CHARS])
    program_stem = ntpath.splitext(program)[0]
    names_target = bool(program_stem and re.search(r"(?i)(?<!\w)" + re.escape(program_stem) + r"(?:\.exe)?(?!\w)", description[:MAX_FIELD_CHARS]))
    if description_match and indirect and not names_target:
        add("TX_DEC_DESCRIPTION_TARGET_HINT", "deception", "Description names a document type while the target invokes an interpreter or proxy.", ["string_data.name_string", target_source], {"hint": description_match.group(0), "description": description[:256], "target_program": program}, review=True, attack=("T1036",))

    argument_preview = arguments[:MAX_FIELD_CHARS]
    whitespace = list(re.finditer(r"[ \t]{20,}", argument_preview))
    metrics["arguments"] = {"character_count": len(arguments), "trailing_space_count": len(arguments) - len(arguments.rstrip(" \t")), "long_whitespace_run_count_in_preview": len(whitespace), "preview_truncated": len(arguments) > MAX_FIELD_CHARS}
    if len(arguments) >= 260:
        add("TX_DEC_LONG_ARGUMENTS", "deception", "Arguments reach the inspection-length threshold; actual dialog clipping is not measured.", ["string_data.command_line_arguments"], {"character_count": len(arguments), "threshold": 260})
    if whitespace:
        add("TX_DEC_ARGUMENT_PADDING", "deception", "Arguments contain a long run of spaces or tabs.", ["string_data.command_line_arguments"], {"runs": [{"offset": item.start(), "length": len(item.group())} for item in whitespace[:MAX_EXAMPLES]], "count_in_preview": len(whitespace)}, attack=("T1027",))
    if metrics["arguments"]["trailing_space_count"] >= 20:
        add("TX_DEC_TRAILING_PADDING", "deception", "Arguments end with at least twenty spaces or tabs.", ["string_data.command_line_arguments"], {"count": metrics["arguments"]["trailing_space_count"]})

    parts = [part for part in re.split(r"[\\/]+", relative[:MAX_FIELD_CHARS]) if part]
    traversal_count = sum(part == ".." for part in parts)
    metrics["relative_path"] = {"segment_count": len(parts), "parent_traversal_count": traversal_count, "absolute": ntpath.isabs(relative[:MAX_FIELD_CHARS]), "preview_truncated": len(relative) > MAX_FIELD_CHARS}
    if traversal_count:
        add("TX_DEC_RELATIVE_TRAVERSAL", "deception", "Relative-path metadata contains parent-directory traversal components.", ["string_data.relative_path"], metrics["relative_path"])
    lure_ids = [item["rule_id"] for item in features if item["rule_id"] in {"TX_DEC_DOUBLE_EXTENSION", "TX_DEC_ICON_TARGET_HINT", "TX_DEC_DESCRIPTION_TARGET_HINT"}]
    if traversal_count >= 3 and lure_ids and actionable:
        add("TX_DEC_TRAVERSAL_LURE_CONTEXT", "deception", "Deep parent traversal co-occurs with a presentation hint and a static handoff, staging, or retrieval role.", ["string_data.relative_path", "attack_chain.evidence", *[source for item in features if item["rule_id"] in lure_ids for source in item["source_fields"]]], {"traversal_count": traversal_count, "lure_rule_ids": lure_ids, "roles": actionable}, review=True, attack=("T1036",))

    show = header.get("show_command")
    if show in {0, 2, 6, 7, 11}:
        add("TX_DEC_WINDOW_STATE", "deception", "Header requests a non-default window presentation; application behavior is unobserved.", ["header.show_command"], {"show_command": show, "within_shell_link_defined_values": show == 7, "state": "hidden" if show == 0 else "minimized"})
    file_attributes = header.get("file_attributes") or []
    if "HIDDEN" in file_attributes or (isinstance(header.get("file_attributes_raw"), int) and header["file_attributes_raw"] & 2):
        add("TX_DEC_TARGET_HIDDEN_ATTRIBUTE", "deception", "Stored target metadata includes HIDDEN; this is not the shortcut's filesystem attribute.", ["header.file_attributes"], {"attribute": "HIDDEN", "scope": "stored_target_metadata"})
    if invocation["category"] == "interpreter" and program in {"powershell.exe", "pwsh.exe"}:
        hidden_match = re.search(r"(?i)(?:^|\s)-(?:windowstyle|w)\s+hidden(?=\s|$)", argument_preview)
        if hidden_match:
            add("TX_EVA_HIDDEN_WINDOW_REQUEST", "evasion", "PowerShell arguments request a hidden window.", ["string_data.command_line_arguments"], {"offset": hidden_match.start(), "observed": hidden_match.group(0).strip()}, attack=("T1564.003",))

    text_fields = {
        "source.name": source_name, "string_data.name_string": description,
        "string_data.command_line_arguments": arguments, "string_data.relative_path": relative,
        "string_data.icon_location": icon, "canonical.target_path": target,
    }
    for field, value in (canonical.get("source_fields") or {}).items():
        if len(text_fields) >= MAX_TEXT_FIELDS:
            break
        text_fields.setdefault(field, _text(value))
    for field, text in text_fields.items():
        preview = text[:MAX_FIELD_CHARS]
        for rule_id, characters, label in (
            ("TX_DEC_BIDI_CONTROL", BIDI_CONTROLS, "bidirectional presentation control"),
            ("TX_DEC_INVISIBLE_FORMAT", HIDDEN_FORMAT_CONTROLS, "invisible formatting character"),
        ):
            hits = []
            hit_count = 0
            for index, char in enumerate(preview):
                if char in characters:
                    hit_count += 1
                    if len(hits) < MAX_EXAMPLES:
                        hits.append({"offset": index, "codepoint": f"U+{ord(char):04X}", "name": unicodedata.name(char, "UNNAMED")})
            if hit_count:
                add(rule_id, "deception", f"Field contains a {label}; language and application context require review.", [field], {"characters": hits, "count_in_preview": hit_count, "preview_truncated": len(text) > MAX_FIELD_CHARS}, attack=("T1036",))
        controls = []
        control_count = 0
        for index, char in enumerate(preview):
            if unicodedata.category(char) == "Cc" and char not in "\t\r\n":
                control_count += 1
                if len(controls) < MAX_EXAMPLES:
                    controls.append({"offset": index, "codepoint": f"U+{ord(char):04X}"})
        if control_count:
            add("TX_EVA_CONTROL_CHARACTER", "evasion", "Field contains control characters beyond ordinary whitespace.", [field], {"characters": controls, "count_in_preview": control_count})

    anomaly_groups: dict[str, list[dict[str, Any]]] = {}
    for index, anomaly in enumerate((result.get("anomalies") or [])[:4096]):
        code = anomaly.get("code", "")
        group = None
        if code in {"ENCODING_DECODE_ERROR", "ENCODING_AMBIGUOUS"}:
            group = "encoding"
        elif "SHELL_ITEM" in code or "SHELLITEM" in code or code.startswith("ID_LIST"):
            group = "shell_item"
        elif "LENGTH_OUT_OF_RANGE" in code or (code.startswith("INVALID_") and any(part in code for part in ("SIZE", "LENGTH"))) or code == "STRING_DATA_UNRECOVERABLE":
            group = "length_or_boundary"
        if group:
            anomaly_groups.setdefault(group, []).append({"index": index, "code": code, "field": anomaly.get("field"), "offset": anomaly.get("offset")})
    for group, observed in anomaly_groups.items():
        add("TX_EVA_" + group.upper(), "evasion", "Parser observations map to a structural taxonomy family; intentional tampering is not established.", [f"anomalies[{item['index']}]" for item in observed], {"family": group, "anomalies": observed}, attack=("T1027",))
    overlay = result.get("overlay") or {}
    if overlay.get("size", 0) > 0:
        add("TX_EVA_POST_TERMINAL_DATA", "evasion", "Bytes follow the terminal block; neither payload type nor subsequent execution is inferred.", ["overlay.offset", "overlay.size", "overlay.all_zero", "overlay.magic_hex"], {key: overlay.get(key) for key in ("offset", "size", "all_zero", "magic_hex", "sha256")}, attack=("T1027",))
    for index, item in enumerate((canonical.get("obfuscation") or [])[:128]):
        rule_id = item.get("rule_id", "")
        family = "encoding" if rule_id == "OBF_BASE64" else "token" if rule_id in {"OBF_CHAR_CONCAT", "OBF_CMD_DELAYED_EXPANSION", "OBF_ENV_FRAGMENT"} else "character"
        add("TX_EVA_COMMAND_OBFUSCATION", "evasion", "Existing lexical observations identify an obfuscation candidate, including benign uses.", [f"canonical.obfuscation[{index}]"], {"family": family, "source_rule_id": rule_id, "count": item.get("count")}, attack=("T1027",))

    raw_command = " ".join(part for part in (target, arguments) if part)
    normalization = normalize_command(raw_command, environment=environment)
    result["taxonomy"] = {
        "schema_version": "1.0",
        "method": "bounded_static_field_predicates",
        "scope": "recovered_shortcut_fields_only",
        "dimensions": {dimension: list(dict.fromkeys(item["rule_id"] for item in features if item["dimension"] == dimension)) for dimension in ("deception", "evasion", "execution")},
        "features": features,
        "metrics": metrics,
        "invocation": invocation,
        "normalization": normalization,
        "command_actions": command_actions,
        "payload_source_references": payload_sources,
        "limits": {"max_field_characters": MAX_FIELD_CHARS, "max_text_fields": MAX_TEXT_FIELDS, "truncated_fields": [field for field, text in text_fields.items() if len(text) > MAX_FIELD_CHARS]},
        "affects_detection_score": False,
        "limitations": [
            "observations_not_malice_verdicts", "missing_feature_not_evidence_of_absence",
            "no_runtime_or_payload_inspection", "icon_resource_pixels_not_inspected",
            "description_hints_not_semantic_truth", "dialog_clipping_not_reproduced",
            "executable_identity_not_signature_verified", "not_all_paper_behaviors_statically_observable",
        ] + (["partial_parse"] if (result.get("parse") or {}).get("partial") else []),
    }
    return result
