"""Human-readable terminal reports for LNKer analysis results."""

from __future__ import annotations

import os
import re
import sys
from typing import Any, TextIO

from . import __version__


_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)?)")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_FORMAT_CONTROL = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_WHITESPACE = re.compile(r"\s+")


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, value: Any, code: str) -> str:
        text = str(value)
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else text

    def bold(self, value: Any) -> str:
        return self.paint(value, "1")

    def dim(self, value: Any) -> str:
        return self.paint(value, "2")

    def red(self, value: Any) -> str:
        return self.paint(value, "31")

    def green(self, value: Any) -> str:
        return self.paint(value, "32")

    def yellow(self, value: Any) -> str:
        return self.paint(value, "33")

    def magenta(self, value: Any) -> str:
        return self.paint(value, "35")

    def cyan(self, value: Any) -> str:
        return self.paint(value, "36")


def _color_enabled(mode: str, stream: TextIO) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    if os.environ.get("NO_COLOR") is not None or os.environ.get("TERM", "").lower() == "dumb":
        return False
    if not bool(getattr(stream, "isatty", lambda: False)()):
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt

        handle = msvcrt.get_osfhandle(stream.fileno())
        mode_value = ctypes.c_uint32()
        kernel32 = ctypes.windll.kernel32
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode_value)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode_value.value | 0x0004))
    except (AttributeError, OSError, ValueError):
        return False


def _safe(value: Any, limit: int = 240) -> str:
    """Render untrusted LNK text without terminal control sequences."""
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = str(value)
    text = _ANSI_ESCAPE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL.sub("�", text)
    text = _FORMAT_CONTROL.sub("�", text)
    text = _WHITESPACE.sub(" ", text).strip()
    if not text:
        return "—"
    if len(text) > limit:
        return text[: max(1, limit - 1)] + "…"
    return text


def _decoded(value: Any) -> str:
    if isinstance(value, dict):
        return _safe(value.get("text"))
    return _safe(value)


def _items(values: Any, *, limit: int = 8) -> str:
    if not values:
        return "—"
    sequence = list(values) if isinstance(values, (list, tuple, set)) else [values]
    shown = [_safe(value, 80) for value in sequence[:limit]]
    if len(sequence) > limit:
        shown.append(f"+{len(sequence) - limit} more")
    return ", ".join(shown)


def _size(value: Any) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return "—"
    if number < 1024:
        return f"{number} B"
    if number < 1024 * 1024:
        return f"{number / 1024:.1f} KiB ({number:,} B)"
    return f"{number / (1024 * 1024):.1f} MiB ({number:,} B)"


def _offset(value: Any) -> str:
    try:
        return f"0x{int(value):08X}"
    except (TypeError, ValueError):
        return "—"


def _kv(lines: list[str], palette: _Palette, label: str, value: Any, *, indent: str = "  ") -> None:
    lines.append(f"{indent}{palette.dim(label.ljust(18))} {_safe(value)}")


def _heading(lines: list[str], palette: _Palette, title: str) -> None:
    lines.append("")
    lines.append(palette.paint(title, "1;36"))


def _parse_badge(parse: dict[str, Any], palette: _Palette) -> str:
    if not parse.get("recognized_lnk"):
        return palette.red("✗ NOT RECOGNIZED")
    if parse.get("partial"):
        return palette.red("✗ PARTIAL")
    if parse.get("recovered"):
        return palette.yellow("⚠ RECOVERED")
    if parse.get("complete"):
        return palette.green("✓ COMPLETE")
    return palette.yellow("⚠ INCOMPLETE")


def _verdict(value: Any, palette: _Palette) -> str:
    verdict = _safe(value).upper()
    if verdict in {"HIGH_RISK", "MALICIOUS"}:
        return palette.red(verdict)
    if verdict in {"SUSPICIOUS", "UNDETERMINED"}:
        return palette.yellow(verdict)
    if verdict in {"BENIGN", "LOW_RISK"}:
        return palette.green(verdict)
    return palette.dim(verdict)


def _render_header(lines: list[str], palette: _Palette, result: dict[str, Any]) -> None:
    source = result.get("source") or {}
    parse = result.get("parse") or {}
    lines.append(palette.paint(f"LNKer {__version__}", "1;36") + palette.dim("  ·  static Windows Shell Link analysis"))
    lines.append(palette.dim("━" * 88))
    lines.append(palette.bold(_safe(source.get("name") or "unnamed sample", 160)))
    _kv(lines, palette, "Sample ID", source.get("id") or source.get("sha256"))
    _kv(lines, palette, "Size", _size(source.get("size")))
    _kv(lines, palette, "SHA-256", source.get("sha256"))
    consumed = parse.get("bytes_consumed")
    consumed_text = f"{consumed:,} / {source.get('size'):,} bytes" if isinstance(consumed, int) and isinstance(source.get("size"), int) else "—"
    lines.append(f"  {palette.dim('Parse'.ljust(18))} {_parse_badge(parse, palette)}  ·  {consumed_text}")


def _render_shell_header(lines: list[str], palette: _Palette, header: dict[str, Any]) -> None:
    lines.append(palette.bold("├─ ShellLinkHeader") + palette.dim("  @ 0x00000000"))
    lines.append(f"│  {palette.dim('HeaderSize'.ljust(16))} {_offset(header.get('header_size'))}")
    lines.append(f"│  {palette.dim('LinkFlags'.ljust(16))} {_items(header.get('link_flags'), limit=12)}")
    lines.append(f"│  {palette.dim('FileAttributes'.ljust(16))} {_items(header.get('file_attributes'))}")
    times = [
        f"created {_safe(header.get('creation_time'))}",
        f"accessed {_safe(header.get('access_time'))}",
        f"written {_safe(header.get('write_time'))}",
    ]
    lines.append(f"│  {palette.dim('Timestamps'.ljust(16))} {' · '.join(times)}")
    lines.append(
        f"│  {palette.dim('Target metadata'.ljust(16))} size={_size(header.get('target_file_size'))}, "
        f"show={_safe(header.get('show_command'))}, icon={_safe(header.get('icon_index'))}"
    )


def _render_id_list(lines: list[str], palette: _Palette, id_list: dict[str, Any]) -> None:
    items = id_list.get("items") or []
    status = "terminated" if id_list.get("terminated") else "unterminated"
    lines.append(
        palette.bold(f"├─ LinkTargetIDList [{len(items)} item{'s' if len(items) != 1 else ''}]")
        + palette.dim(f"  @ {_offset(id_list.get('offset'))}  ·  {status}")
    )
    if not items:
        lines.append(f"│  {palette.dim('└─ no ItemID entries')}")
        return
    for index, item in enumerate(items):
        item_status = _safe(item.get("status"))
        if item.get("class_name"):
            name = _safe(item["class_name"])
        else:
            try:
                name = f"class 0x{int(item.get('class_type', 0)):02X}"
            except (TypeError, ValueError):
                name = "UnknownShellItem"
        detail_values = item.get("strings") or []
        if item.get("guid_name"):
            detail_values = [item.get("guid_name"), *detail_values]
        detail = _items(detail_values, limit=4)
        metadata = f"@ {_offset(item.get('offset'))}, {item.get('size', '?')} B, {item_status}"
        lines.append(
            f"│  ├─ [{index}] {palette.cyan(name)}  "
            f"{palette.dim(metadata)}"
        )
        if detail != "—":
            lines.append(f"│  │  {palette.dim('Value'.ljust(14))} {detail}")


def _render_link_info(lines: list[str], palette: _Palette, link_info: dict[str, Any]) -> None:
    lines.append(palette.bold("├─ LinkInfo") + palette.dim(f"  @ {_offset(link_info.get('offset'))}"))
    local = link_info.get("local_base_path_unicode") or link_info.get("local_base_path")
    suffix = link_info.get("common_path_suffix_unicode") or link_info.get("common_path_suffix")
    lines.append(f"│  {palette.dim('Flags'.ljust(16))} {_items(link_info.get('flags'))}")
    lines.append(f"│  {palette.dim('LocalBasePath'.ljust(16))} {_decoded(local)}")
    lines.append(f"│  {palette.dim('CommonPathSuffix'.ljust(16))} {_decoded(suffix)}")
    volume = link_info.get("volume") or {}
    if volume:
        label = _decoded(volume.get("label"))
        lines.append(
            f"│  {palette.dim('Volume'.ljust(16))} drive_type={_safe(volume.get('drive_type'))}, "
            f"serial={_safe(volume.get('serial_number'))}, label={label}"
        )
    network = link_info.get("network") or link_info.get("common_network_relative_link") or {}
    if isinstance(network, dict) and network:
        net_name = network.get("net_name_unicode") or network.get("net_name")
        device = network.get("device_name_unicode") or network.get("device_name")
        lines.append(f"│  {palette.dim('Network'.ljust(16))} name={_decoded(net_name)}, device={_decoded(device)}")


def _render_string_data(lines: list[str], palette: _Palette, values: dict[str, Any]) -> None:
    labels = {
        "name_string": "NameString",
        "relative_path": "RelativePath",
        "working_dir": "WorkingDirectory",
        "command_line_arguments": "Arguments",
        "icon_location": "IconLocation",
    }
    lines.append(palette.bold(f"├─ StringData [{len(values)} field{'s' if len(values) != 1 else ''}]"))
    if not values:
        lines.append(f"│  {palette.dim('└─ no optional strings')}")
        return
    for key, value in values.items():
        label = labels.get(key, key)
        encoding = value.get("encoding") if isinstance(value, dict) else None
        confidence = value.get("confidence") if isinstance(value, dict) else None
        metadata = []
        if encoding:
            metadata.append(_safe(encoding))
        if isinstance(confidence, (int, float)):
            metadata.append(f"confidence {confidence:.2f}")
        if isinstance(value, dict) and value.get("ambiguous"):
            metadata.append("ambiguous")
        if isinstance(value, dict) and value.get("had_errors"):
            metadata.append("decode errors")
        suffix = palette.dim("  ·  " + ", ".join(metadata)) if metadata else ""
        lines.append(f"│  {palette.dim(label.ljust(18))} {_decoded(value)}{suffix}")


def _render_extra_data(
    lines: list[str],
    palette: _Palette,
    blocks: list[dict[str, Any]],
    overlay: Any,
    anomalies: list[dict[str, Any]],
) -> None:
    lines.append(palette.bold(f"├─ ExtraData [{len(blocks)} block{'s' if len(blocks) != 1 else ''}]"))
    for index, block in enumerate(blocks):
        block_type = _safe(block.get("type") or "UnknownExtraDataBlock")
        block_size = block.get("size", block.get("available_size", "?"))
        signature = _safe(block.get("signature"))
        metadata = f"@ {_offset(block.get('offset'))}, {block_size} B, {signature}"
        lines.append(
            f"│  ├─ [{index}] {palette.magenta(block_type)}  "
            f"{palette.dim(metadata)}"
        )
        strings = _items(block.get("strings"), limit=3)
        if strings != "—":
            lines.append(f"│  │  {palette.dim('Strings'.ljust(14))} {strings}")
        if block.get("items"):
            lines.append(f"│  │  {palette.dim('Nested ItemIDs'.ljust(14))} {len(block['items'])}")
    terminal_missing = any(item.get("code") == "MISSING_TERMINAL_BLOCK" for item in anomalies)
    if overlay:
        kind = "zero padding" if overlay.get("all_zero") else "non-zero overlay"
        metadata = f"@ {_offset(overlay.get('offset'))}, {_size(overlay.get('size'))}, {kind}"
        lines.append(
            f"│  └─ {palette.yellow('Bytes after TerminalBlock')}  "
            f"{palette.dim(metadata)}"
        )
    elif terminal_missing:
        lines.append(f"│  └─ {palette.yellow('TerminalBlock missing')}")
    else:
        lines.append(f"│  └─ {palette.green('TerminalBlock / EOF')}" )


def _render_recovery(lines: list[str], palette: _Palette, result: dict[str, Any]) -> None:
    gaps = result.get("recovery_gaps") or []
    if not gaps:
        return
    lines.append(palette.bold(f"└─ RecoveryGaps [{len(gaps)}]"))
    for index, gap in enumerate(gaps):
        metadata = f"@ {_offset(gap.get('offset'))}, {_size(gap.get('size'))}"
        lines.append(
            f"   ├─ [{index}] {_safe(gap.get('before_section') or gap.get('field') or 'gap')}  "
            f"{palette.dim(metadata)}"
        )


def _render_execution(lines: list[str], palette: _Palette, result: dict[str, Any]) -> None:
    canonical = result.get("canonical") or {}
    _heading(lines, palette, "EXECUTION CONTEXT")
    _kv(lines, palette, "Target", canonical.get("target_path"))
    _kv(lines, palette, "Arguments", canonical.get("arguments_raw"))
    _kv(lines, palette, "Command", canonical.get("combined_command"))
    _kv(lines, palette, "URLs", _items(canonical.get("urls")))
    _kv(lines, palette, "UNC paths", _items(canonical.get("unc_paths")))
    _kv(lines, palette, "Executables", _items(canonical.get("executables")))


def _render_assessment(lines: list[str], palette: _Palette, result: dict[str, Any]) -> None:
    detection = result.get("detection") or {}
    chain = result.get("attack_chain") or {}
    anomalies = result.get("anomalies") or []
    _heading(lines, palette, "STATIC ASSESSMENT")
    verdict = _verdict(detection.get("verdict"), palette)
    lines.append(
        f"  {palette.dim('Detection'.ljust(18))} {verdict}  ·  "
        f"score {detection.get('score', 0)} (heuristic, not probability)"
    )
    roles = [chain.get("primary_role"), *(chain.get("secondary_roles") or [])]
    role_text = _items([item for item in roles if item])
    confidence = _safe(chain.get("confidence"))
    lines.append(
        f"  {palette.dim('Attack-chain role'.ljust(18))} {palette.magenta(role_text)}"
        f"  ·  {confidence} confidence"
    )
    role_evidence = [item.get("rule_id") for item in chain.get("evidence") or []]
    _kv(lines, palette, "Role evidence", _items(role_evidence, limit=12) if role_evidence else "none")
    intrinsic = chain.get("intrinsic_assessment") or {}
    dependency = chain.get("dependency_context") or {}
    if intrinsic.get("scope"):
        _kv(lines, palette, "Assessment scope", intrinsic.get("scope"))
    if dependency:
        dependency_status = dependency.get("assessment_status") or "not_assessed"
        reference_count = dependency.get("reference_count", len(dependency.get("references") or []))
        _kv(
            lines,
            palette,
            "Dependency boundary",
            f"{reference_count} reference(s); payload verdict {dependency_status}; excluded from intrinsic assessment",
        )
    indicators = detection.get("indicators") or []
    if indicators:
        _kv(lines, palette, "Indicators", _items([item.get("rule_id") for item in indicators], limit=12))
    else:
        _kv(lines, palette, "Indicators", "none")
    for key, label in (("yara", "YARA"), ("yara_x", "YARA-X")):
        scan = result.get(key) or {}
        if scan.get("status") == "not_requested":
            continue
        matches = [item.get("rule") for item in scan.get("matches") or []]
        _kv(lines, palette, label, f"{_safe(scan.get('status'))} · matches: {_items(matches)}")
        if scan.get("errors"):
            _kv(lines, palette, f"{label} reason", scan["errors"][0], indent="    ")
    _kv(lines, palette, "Anomalies", len(anomalies))
    for anomaly in anomalies[:12]:
        severity = _safe(anomaly.get("severity")).upper()
        badge = palette.red(severity) if severity == "ERROR" else palette.yellow(severity) if severity == "WARNING" else palette.dim(severity)
        lines.append(
            f"    {badge}  {_safe(anomaly.get('code'))}  "
            f"{palette.dim(_offset(anomaly.get('offset')))}  {_safe(anomaly.get('message'), 180)}"
        )
    if len(anomalies) > 12:
        lines.append(palette.dim(f"    … {len(anomalies) - 12} additional anomalies are available in JSON output"))
    taxonomy = result.get("taxonomy") or {}
    if taxonomy:
        _heading(lines, palette, "TAXONOMY OBSERVATIONS")
        for dimension, rule_ids in (taxonomy.get("dimensions") or {}).items():
            _kv(lines, palette, dimension.title(), _items(rule_ids, limit=8))
        _kv(lines, palette, "Invocation", (taxonomy.get("invocation") or {}).get("category"))
        _kv(lines, palette, "Boundary", "field observations; not confirmed execution or maliciousness")
    knowledge = result.get("knowledge") or {}
    if knowledge:
        _heading(lines, palette, "KNOWLEDGE CONTEXT")
        _kv(lines, palette, "Matched rules", _items([item.get("rule_id") for item in knowledge.get("matched_rules", [])]))
        _kv(lines, palette, "ATT&CK candidates", _items([item.get("id") for item in knowledge.get("technique_candidates", [])]))
        _kv(lines, palette, "Rule evaluation", "bounded/incomplete" if not knowledge.get("evaluation_complete", True) else "complete")
        _kv(lines, palette, "Boundary", "local knowledge matches do not change the intrinsic verdict")
    lines.append("")
    lines.append(palette.dim("Static-only: no shortcut, target, URL, UNC path, or payload was executed or accessed."))


def _render_single(result: dict[str, Any], palette: _Palette) -> str:
    lines: list[str] = []
    _render_header(lines, palette, result)
    _heading(lines, palette, "LNK STRUCTURE")
    header = result.get("header")
    if not header:
        lines.append(palette.red("└─ ShellLinkHeader was not recognized; structured parsing stopped."))
    else:
        _render_shell_header(lines, palette, header)
        id_list = result.get("link_target_id_list")
        if id_list is not None:
            _render_id_list(lines, palette, id_list)
        link_info = result.get("link_info")
        if link_info is not None:
            _render_link_info(lines, palette, link_info)
        _render_string_data(lines, palette, result.get("string_data") or {})
        _render_extra_data(
            lines,
            palette,
            result.get("extra_data") or [],
            result.get("overlay"),
            result.get("anomalies") or [],
        )
        _render_recovery(lines, palette, result)
    _render_execution(lines, palette, result)
    _render_assessment(lines, palette, result)
    return "\n".join(lines)


def _render_batch(report: dict[str, Any], palette: _Palette) -> str:
    results = report.get("results") or []
    summary = report.get("summary") or {}
    lines = [
        palette.paint(f"LNKer {__version__}", "1;36") + palette.dim("  ·  static batch analysis"),
        palette.dim("━" * 88),
        f"Analyzed {summary.get('analyzed', len(results))}/{summary.get('requested', len(results))} files  ·  "
        f"recognized LNK: {summary.get('recognized_lnk', 0)}  ·  errors: {summary.get('operational_errors', 0)}",
        "",
        palette.paint(f"{'STATUS':<12} {'VERDICT':<14} {'ROLE':<12} FILE", "1;36"),
    ]
    for result in results:
        source = result.get("source") or {}
        parse = result.get("parse") or {}
        detection = result.get("detection") or {}
        chain = result.get("attack_chain") or {}
        if parse.get("complete"):
            status = palette.green(f"{'complete':<12}")
        elif parse.get("partial"):
            status = palette.red(f"{'partial':<12}")
        else:
            status = palette.yellow(f"{'unknown':<12}")
        verdict_text = _safe(detection.get("verdict"), 14)
        role = _safe(chain.get("primary_role"), 12)
        lines.append(f"{status} {verdict_text:<14} {role:<12} {_safe(source.get('name'), 100)}")
    corpus = summary.get("corpus") or {}
    if corpus:
        _heading(lines, palette, "CORPUS COUNTS")
        _kv(lines, palette, "Role denominator", f"{corpus['recognized_lnk_files']} recognized files; {corpus['unique_role_denominator']} consistent unique hashes")
        for role, count in corpus["file_primary_role_counts"].items():
            _kv(lines, palette, role, count)
    if report.get("errors"):
        _heading(lines, palette, "OPERATIONAL ERRORS")
        for error in report["errors"]:
            lines.append(f"  {palette.red('✗')} {_safe(error.get('path'))}: {_safe(error.get('error'))}")
    if report.get("outputs"):
        _heading(lines, palette, "WRITTEN OUTPUTS")
        for kind, value in report["outputs"].items():
            path = value.get("path") if isinstance(value, dict) else value
            _kv(lines, palette, kind.upper(), path)
    lines.extend(["", palette.dim("Use -f for a full per-file structure view; use --format json or -j for machine-readable details.")])
    return "\n".join(lines)


def render_report(report: dict[str, Any], *, color: str = "auto", stream: TextIO | None = None) -> str:
    """Render an analysis report for a terminal without changing its JSON schema."""
    if color not in {"auto", "always", "never"}:
        raise ValueError("color must be one of: auto, always, never")
    target_stream = stream or sys.stdout
    palette = _Palette(_color_enabled(color, target_stream))
    if "results" not in report:
        status = _safe(report.get("status") or "error").upper()
        message = _safe(report.get("error") or "The analysis could not be completed")
        return f"{palette.paint('LNKer', '1;36')}  {palette.red(status)}\n{message}"
    results = report.get("results") or []
    if len(results) == 1:
        rendered = _render_single(results[0], palette)
        if not report.get("errors") and not report.get("outputs"):
            return rendered
        lines = [rendered]
        if report.get("errors"):
            _heading(lines, palette, "OPERATIONAL ERRORS")
            for error in report["errors"]:
                lines.append(f"  {palette.red('✗')} {_safe(error.get('path'))}: {_safe(error.get('error'))}")
        if report.get("outputs"):
            _heading(lines, palette, "WRITTEN OUTPUTS")
            for kind, value in report["outputs"].items():
                path = value.get("path") if isinstance(value, dict) else value
                _kv(lines, palette, kind.upper(), path)
        return "\n".join(lines)
    return _render_batch(report, palette)
