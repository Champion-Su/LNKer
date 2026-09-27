from __future__ import annotations

import hashlib
import math
import ntpath
import os
import struct
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from . import __version__
from .encoding import DecodedText, decode_ansi, decode_utf16le, extract_strings
from .model import Anomaly, BoundsError, ParseState


LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
HEADER_SIZE = 0x4C
MAX_FILE_SIZE = 256 * 1024 * 1024
MAX_RECOVERY_SCAN = 1024 * 1024

LINK_FLAGS = {
    0x00000001: "HasLinkTargetIDList",
    0x00000002: "HasLinkInfo",
    0x00000004: "HasName",
    0x00000008: "HasRelativePath",
    0x00000010: "HasWorkingDir",
    0x00000020: "HasArguments",
    0x00000040: "HasIconLocation",
    0x00000080: "IsUnicode",
    0x00000100: "ForceNoLinkInfo",
    0x00000200: "HasExpString",
    0x00000400: "RunInSeparateProcess",
    0x00001000: "HasDarwinID",
    0x00002000: "RunAsUser",
    0x00004000: "HasExpIcon",
    0x00008000: "NoPidlAlias",
    0x00020000: "RunWithShimLayer",
    0x00040000: "ForceNoLinkTrack",
    0x00080000: "EnableTargetMetadata",
    0x00100000: "DisableLinkPathTracking",
    0x00200000: "DisableKnownFolderTracking",
    0x00400000: "DisableKnownFolderAlias",
    0x00800000: "AllowLinkToLink",
    0x01000000: "UnaliasOnSave",
    0x02000000: "PreferEnvironmentPath",
    0x04000000: "KeepLocalIDListForUNCTarget",
}

FILE_ATTRIBUTES = {
    0x00000001: "READONLY",
    0x00000002: "HIDDEN",
    0x00000004: "SYSTEM",
    0x00000010: "DIRECTORY",
    0x00000020: "ARCHIVE",
    0x00000040: "DEVICE",
    0x00000080: "NORMAL",
    0x00000100: "TEMPORARY",
    0x00000200: "SPARSE_FILE",
    0x00000400: "REPARSE_POINT",
    0x00000800: "COMPRESSED",
    0x00001000: "OFFLINE",
    0x00002000: "NOT_CONTENT_INDEXED",
    0x00004000: "ENCRYPTED",
}

EXTRA_SIGNATURES = {
    0xA0000001: "EnvironmentVariableDataBlock",
    0xA0000002: "ConsoleDataBlock",
    0xA0000003: "TrackerDataBlock",
    0xA0000004: "ConsoleFEDataBlock",
    0xA0000005: "SpecialFolderDataBlock",
    0xA0000006: "DarwinDataBlock",
    0xA0000007: "IconEnvironmentDataBlock",
    0xA0000008: "ShimDataBlock",
    0xA0000009: "PropertyStoreDataBlock",
    0xA000000B: "KnownFolderDataBlock",
    0xA000000C: "VistaAndAboveIDListDataBlock",
}

STRING_FLAGS = (
    (0x00000004, "name_string"),
    (0x00000008, "relative_path"),
    (0x00000010, "working_dir"),
    (0x00000020, "command_line_arguments"),
    (0x00000040, "icon_location"),
)

SHELL_ITEM_CLASSES = {
    0x1F: "RootFolderShellItem",
    0x2E: "GuidShellItem",
    0x2F: "VolumeShellItem",
    0x31: "FileEntryShellItem",
    0x32: "FileEntryShellItem",
    0x35: "FileEntryShellItem",
    0x36: "FileEntryShellItem",
    0x40: "NetworkLocationShellItem",
    0x4C: "NetworkLocationShellItem",
    0x61: "UriShellItem",
    0x71: "ControlPanelShellItem",
    0x74: "UsersPropertyViewShellItem",
    0x79: "AppShellItem",
    0xC3: "DelegateShellItem",
}

KNOWN_SHELL_GUIDS = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "This PC",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "Documents",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "Network",
    "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
    "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "User Profile",
    "4234d49b-0245-4df3-b780-3893943456e1": "Applications",
}

PROPERTY_STORE_SHELL_DETAILS = "28636aa6-953d-11d2-b5d6-00c04fd918d0"
VM_MAC_PREFIXES = {
    "000f4b": "Virtual Iron",
    "00144f": "Oracle VirtualBox",
    "00155d": "Microsoft Hyper-V",
    "0021f6": "Oracle VirtualBox",
    "005056": "VMware",
    "080027": "Oracle VirtualBox",
    "525400": "QEMU/KVM",
}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    return round(-sum((count / length) * math.log2(count / length) for count in counts if count), 3)


def _filetime(value: int) -> str | None:
    if value == 0:
        return None
    try:
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)
    except (OverflowError, ValueError):
        return None
    if not 1601 <= dt.year <= 9999:
        return None
    return dt.isoformat().replace("+00:00", "Z")


def _dos_datetime(date_value: int, time_value: int) -> str | None:
    if not date_value and not time_value:
        return None
    try:
        year = 1980 + ((date_value >> 9) & 0x7F)
        month = (date_value >> 5) & 0x0F
        day = date_value & 0x1F
        hour = (time_value >> 11) & 0x1F
        minute = (time_value >> 5) & 0x3F
        second = (time_value & 0x1F) * 2
        return datetime(year, month, day, hour, minute, second).isoformat()
    except ValueError:
        return None


def _shell_item_class_name(class_type: int | None) -> str | None:
    if class_type is None:
        return None
    if class_type in SHELL_ITEM_CLASSES:
        return SHELL_ITEM_CLASSES[class_type]
    family = class_type & 0x70
    if family == 0x20:
        return "VolumeShellItem"
    if family == 0x30:
        return "FileEntryShellItem"
    return "UnknownShellItem"


def _flags(value: int, mapping: dict[int, str]) -> list[str]:
    return [name for bit, name in mapping.items() if value & bit]


class LNKParser:
    """Bounds-checked, deterministic parser with explicit recovery evidence."""

    def __init__(self, *, max_file_size: int = MAX_FILE_SIZE, recovery_scan: int = MAX_RECOVERY_SCAN):
        if max_file_size <= 0 or recovery_scan < 0:
            raise ValueError("max_file_size must be positive and recovery_scan must be nonnegative")
        self.max_file_size = max_file_size
        self.recovery_scan = recovery_scan
        self.data = b""
        self.anomalies: list[Anomaly] = []
        self.recovery_gaps: list[dict[str, Any]] = []
        self.state = ParseState()

    def _add(
        self,
        code: str,
        severity: str,
        message: str,
        *,
        offset: int | None = None,
        field: str | None = None,
        recovery: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        anomaly = Anomaly(code, severity, message, offset, field, recovery, evidence or {})
        key = (code, offset, field, message)
        if key not in {(a.code, a.offset, a.field, a.message) for a in self.anomalies}:
            self.anomalies.append(anomaly)
        if recovery:
            self.state.recovered = True

    def _capture_recovery_gap(self, start: int, end: int, field: str) -> dict[str, Any] | None:
        """Preserve every byte skipped while resynchronizing at a later boundary."""
        start = max(0, min(start, len(self.data)))
        end = max(start, min(end, len(self.data)))
        if end == start:
            return None
        raw = self.data[start:end]
        gap = {
            "field": field,
            "offset": start,
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "entropy": _entropy(raw),
            "all_zero": not any(raw),
            "magic_hex": raw[:16].hex(),
            "raw_preview_hex": raw[:96].hex(),
        }
        self.recovery_gaps.append(gap)
        return gap

    def _need(self, offset: int, size: int, field_name: str) -> None:
        available = max(0, len(self.data) - offset)
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise BoundsError(offset, size, available, field_name)

    def _u16(self, offset: int, field_name: str = "uint16") -> int:
        self._need(offset, 2, field_name)
        return struct.unpack_from("<H", self.data, offset)[0]

    def _u32(self, offset: int, field_name: str = "uint32") -> int:
        self._need(offset, 4, field_name)
        return struct.unpack_from("<I", self.data, offset)[0]

    def _u64(self, offset: int, field_name: str = "uint64") -> int:
        self._need(offset, 8, field_name)
        return struct.unpack_from("<Q", self.data, offset)[0]

    def _read_c_string(self, start: int, end: int, *, unicode: bool = False) -> DecodedText:
        if start < 0 or start >= end or end > len(self.data):
            return decode_utf16le(b"") if unicode else decode_ansi(b"")
        raw = self.data[start:end]
        if unicode:
            boundary = len(raw)
            for index in range(0, max(0, len(raw) - 1), 2):
                if raw[index : index + 2] == b"\x00\x00":
                    boundary = index
                    break
            return decode_utf16le(raw[:boundary])
        return decode_ansi(raw.split(b"\x00", 1)[0])

    def _parse_header(self) -> dict[str, Any] | None:
        if len(self.data) < 4:
            self._add("TRUNCATED_HEADER", "error", "File is shorter than HeaderSize", offset=0, field="HeaderSize")
            return None
        declared = self._u32(0, "HeaderSize")
        if declared != HEADER_SIZE:
            self._add(
                "INVALID_HEADER_SIZE",
                "error",
                f"HeaderSize is 0x{declared:X}; expected 0x4C",
                offset=0,
                field="HeaderSize",
                evidence={"declared": declared, "expected": HEADER_SIZE},
            )
        if len(self.data) < HEADER_SIZE:
            self._add(
                "TRUNCATED_HEADER",
                "error",
                "ShellLinkHeader is truncated",
                offset=0,
                field="ShellLinkHeader",
                evidence={"available": len(self.data), "required": HEADER_SIZE},
            )
            return None
        clsid = self.data[4:20]
        if clsid != LNK_CLSID:
            self._add(
                "INVALID_LNK_CLSID",
                "error",
                "Shell Link CLSID does not match MS-SHLLINK",
                offset=4,
                field="LinkCLSID",
                evidence={"observed_hex": clsid.hex(), "expected_hex": LNK_CLSID.hex()},
            )
            return None

        self.state.recognized_lnk = declared == HEADER_SIZE
        link_flags = self._u32(20, "LinkFlags")
        file_attributes = self._u32(24, "FileAttributes")
        times = {}
        for name, offset in (("creation_time", 28), ("access_time", 36), ("write_time", 44)):
            raw_value = self._u64(offset, name)
            parsed = _filetime(raw_value)
            times[name] = parsed
            times[f"{name}_raw"] = raw_value
            if raw_value and parsed is None:
                self._add(
                    "INVALID_FILETIME",
                    "warning",
                    f"{name} contains an out-of-range FILETIME",
                    offset=offset,
                    field=name,
                    evidence={"raw": raw_value},
                )

        reserved1 = self._u16(66, "Reserved1")
        reserved2 = self._u32(68, "Reserved2")
        reserved3 = self._u32(72, "Reserved3")
        if any((reserved1, reserved2, reserved3)):
            self._add(
                "NONZERO_RESERVED_HEADER",
                "warning",
                "One or more reserved header fields are non-zero",
                offset=66,
                field="Reserved",
                evidence={"reserved1": reserved1, "reserved2": reserved2, "reserved3": reserved3},
            )

        known_mask = sum(LINK_FLAGS)
        unknown_flags = link_flags & ~known_mask
        if unknown_flags:
            self._add(
                "UNKNOWN_LINK_FLAGS",
                "info",
                f"Unknown LinkFlags bits 0x{unknown_flags:X} are set",
                offset=20,
                field="LinkFlags",
                evidence={"unknown_mask": unknown_flags},
            )

        self.state.sections.append("ShellLinkHeader")
        return {
            "header_size": declared,
            "link_clsid": clsid.hex(),
            "link_flags_raw": link_flags,
            "link_flags": _flags(link_flags, LINK_FLAGS),
            "file_attributes_raw": file_attributes,
            "file_attributes": _flags(file_attributes, FILE_ATTRIBUTES),
            **times,
            "target_file_size": self._u32(52, "FileSize"),
            "icon_index": struct.unpack_from("<i", self.data, 56)[0],
            "show_command": self._u32(60, "ShowCommand"),
            "hot_key": self._u16(64, "HotKey"),
            "reserved": [reserved1, reserved2, reserved3],
        }

    def _plausible_link_info(self, offset: int) -> bool:
        if offset < HEADER_SIZE or offset + 28 > len(self.data):
            return False
        try:
            size = self._u32(offset)
            header_size = self._u32(offset + 4)
            flags = self._u32(offset + 8)
        except BoundsError:
            return False
        valid_header = header_size == 0x1C or header_size >= 0x24
        return valid_header and header_size <= size <= len(self.data) - offset and flags & ~0x3 == 0

    def _find_link_info(self, start: int) -> int | None:
        stop = min(len(self.data) - 27, start + self.recovery_scan)
        for offset in range(max(HEADER_SIZE, start), max(HEADER_SIZE, stop) + 1):
            if self._plausible_link_info(offset):
                return offset
        return None

    def _shell_extensions(self, raw: bytes, offset: int, start: int) -> list[dict[str, Any]]:
        extensions: list[dict[str, Any]] = []
        cursor = max(0, start)
        # Extension blocks are not present in every ShellItem. Locate a bounded
        # BEEF-family signature and verify its size before treating it as one.
        while cursor + 8 <= len(raw) and len(extensions) < 64:
            signature_offset = raw.find(b"\xef\xbe", cursor + 4)
            if signature_offset < 0:
                break
            candidate = signature_offset - 6
            if candidate < cursor or candidate + 8 > len(raw):
                cursor = signature_offset + 2
                continue
            extension_size = struct.unpack_from("<H", raw, candidate)[0]
            signature = struct.unpack_from("<I", raw, candidate + 4)[0]
            if extension_size < 8 or candidate + extension_size > len(raw) or signature & 0xFFFF0000 != 0xBEEF0000:
                cursor = signature_offset + 2
                continue
            extension_raw = raw[candidate : candidate + extension_size]
            extension = {
                "offset": offset + candidate,
                "size": extension_size,
                "version": struct.unpack_from("<H", raw, candidate + 2)[0],
                "signature": f"0x{signature:08X}",
                "strings": extract_strings(extension_raw),
                "raw_sha256": hashlib.sha256(extension_raw).hexdigest(),
            }
            extensions.append(extension)
            cursor = candidate + extension_size
        return extensions

    def _parse_shell_item(self, raw: bytes, offset: int, *, status: str = "preserved") -> dict[str, Any]:
        item_size = len(raw)
        class_type = raw[2] if item_size > 2 else None
        item: dict[str, Any] = {
            "offset": offset,
            "size": item_size,
            "class_type": class_type,
            "class_name": _shell_item_class_name(class_type),
            "status": status,
            "strings": extract_strings(raw),
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "raw_preview_hex": raw[:96].hex(),
        }

        if class_type == 0 and item_size > 2:
            self._add(
                "NULL_SHELL_ITEM_CLASS",
                "error",
                "A non-terminal ShellItem declares class type 0x00",
                offset=offset + 2,
                field="LinkTargetIDList.ItemID.ClassType",
                recovery="preserved the complete item as bounded raw evidence",
                evidence={"item_size": item_size},
            )

        class_name = item["class_name"]
        if class_type in (0x1F, 0x2E) and item_size >= 20:
            try:
                guid = str(uuid.UUID(bytes_le=raw[4:20]))
            except ValueError:
                guid = None
            if guid:
                item["guid"] = guid
                item["guid_name"] = KNOWN_SHELL_GUIDS.get(guid.lower())

            extensions = self._shell_extensions(raw, offset, 20)
            if extensions:
                item["extension_blocks"] = extensions
        elif class_name == "VolumeShellItem" and item_size > 3:
            item["volume"] = {
                "class_flags_raw": class_type & 0x0F if class_type is not None else None,
                "name": decode_ansi(raw[3:].split(b"\x00", 1)[0]).to_dict(),
            }
        elif class_name == "FileEntryShellItem" and item_size >= 14:
            unicode_name = bool(class_type is not None and class_type & 0x04)
            name_raw = raw[14:]
            if unicode_name:
                terminator = next((index for index in range(0, len(name_raw) - 1, 2) if name_raw[index:index + 2] == b"\x00\x00"), len(name_raw))
                primary_name = decode_utf16le(name_raw[:terminator]).to_dict()
                extension_start = 14 + terminator + (2 if terminator < len(name_raw) else 0)
            else:
                terminator = name_raw.find(b"\x00")
                if terminator < 0:
                    terminator = len(name_raw)
                primary_name = decode_ansi(name_raw[:terminator]).to_dict()
                extension_start = 14 + terminator + (1 if terminator < len(name_raw) else 0)
            item["file_entry"] = {
                "file_size": struct.unpack_from("<I", raw, 4)[0],
                "modified_time_dos_raw": struct.unpack_from("<I", raw, 8)[0],
                "modified_time": _dos_datetime(struct.unpack_from("<H", raw, 8)[0], struct.unpack_from("<H", raw, 10)[0]),
                "file_attributes_raw": struct.unpack_from("<H", raw, 12)[0],
                "file_attributes": _flags(struct.unpack_from("<H", raw, 12)[0], FILE_ATTRIBUTES),
                "primary_name": primary_name,
            }
            extensions = self._shell_extensions(raw, offset, extension_start)
            if extensions:
                item["extension_blocks"] = extensions
        elif class_name == "NetworkLocationShellItem" and item_size > 5:
            item["network_location"] = {
                "flags_raw": raw[4],
                "location": decode_ansi(raw[5:].split(b"\x00", 1)[0]).to_dict(),
            }
        return item

    def _parse_id_list(self, offset: int, link_flags: int) -> tuple[dict[str, Any], int]:
        start = offset
        try:
            declared = self._u16(offset, "IDListSize")
        except BoundsError as exc:
            self._add("TRUNCATED_ID_LIST", "error", str(exc), offset=offset, field="IDListSize")
            return {"declared_size": None, "items": []}, len(self.data)
        offset += 2
        available = len(self.data) - offset
        effective = min(declared, available)
        end = offset + effective
        if declared > available:
            recovered = self._find_link_info(offset) if link_flags & 0x2 else None
            if recovered is not None:
                end = recovered
                effective = end - offset
            self._add(
                "ID_LIST_LENGTH_OUT_OF_RANGE",
                "error",
                "IDListSize exceeds the available file bytes",
                offset=start,
                field="IDListSize",
                recovery="resynchronized at LinkInfo" if recovered is not None else "clamped to available bytes",
                evidence={"declared": declared, "available": available, "effective": effective},
            )

        items: list[dict[str, Any]] = []
        cursor = offset
        terminated = False
        while cursor + 2 <= end and len(items) < 4096:
            item_size = self._u16(cursor, "ItemIDSize")
            if item_size == 0:
                cursor += 2
                terminated = True
                break
            if item_size < 3:
                self._add(
                    "INVALID_SHELL_ITEM_SIZE",
                    "error",
                    f"ShellItem size {item_size} is too small",
                    offset=cursor,
                    field="ItemIDSize",
                    recovery="stopped current ID list; later sections remain eligible for recovery",
                )
                break
            if cursor + item_size > end:
                self._add(
                    "SHELL_ITEM_LENGTH_OUT_OF_RANGE",
                    "error",
                    "ShellItem extends beyond IDListSize",
                    offset=cursor,
                    field="ItemIDSize",
                    recovery="preserved the truncated item as raw evidence",
                    evidence={"declared": item_size, "available": end - cursor},
                )
                raw = self.data[cursor:end]
                item = self._parse_shell_item(raw, cursor, status="truncated")
                item["declared_size"] = item_size
                item["available_size"] = len(raw)
                items.append(item)
                cursor = end
                break
            raw = self.data[cursor : cursor + item_size]
            items.append(self._parse_shell_item(raw, cursor))
            cursor += item_size

        if len(items) >= 4096:
            self._add("SHELL_ITEM_LIMIT", "error", "ShellItem safety limit reached", offset=cursor, field="LinkTargetIDList")
        if declared and not terminated:
            self._add(
                "MISSING_ID_LIST_TERMINAL",
                "warning",
                "LinkTargetIDList has no terminal ItemID within its declared boundary",
                offset=cursor,
                field="LinkTargetIDList",
            )

        self.state.sections.append("LinkTargetIDList")
        return {
            "offset": start,
            "declared_size": declared,
            "effective_size": effective,
            "terminated": terminated,
            "items": items,
        }, end

    def _offset_string(self, base: int, relative: int, structure_end: int, *, unicode: bool = False) -> dict[str, Any] | None:
        if relative == 0:
            return None
        absolute = base + relative
        if absolute < base or absolute >= structure_end:
            return None
        available = self.data[absolute:structure_end]
        if unicode:
            boundary = len(available)
            for index in range(0, max(0, len(available) - 1), 2):
                if available[index : index + 2] == b"\x00\x00":
                    boundary = index
                    break
            raw = available[:boundary]
            decoded = decode_utf16le(raw)
        else:
            raw = available.split(b"\x00", 1)[0]
            decoded = decode_ansi(raw)
        return {
            **decoded.to_dict(),
            "offset": absolute,
            "byte_length": len(raw),
            "contains_non_ascii_bytes": any(byte >= 0x80 for byte in raw),
            "raw_hex": raw.hex() if len(raw) <= 256 else raw[:256].hex() + "...",
        }

    def _parse_link_info(self, offset: int) -> tuple[dict[str, Any], int]:
        start = offset
        try:
            size = self._u32(offset, "LinkInfoSize")
            header_size = self._u32(offset + 4, "LinkInfoHeaderSize")
            flags = self._u32(offset + 8, "LinkInfoFlags")
        except BoundsError as exc:
            self._add("TRUNCATED_LINK_INFO", "error", str(exc), offset=offset, field="LinkInfo")
            return {"offset": start, "status": "truncated"}, len(self.data)

        valid_header = header_size == 0x1C or header_size >= 0x24
        if not valid_header or size < header_size or size < 0x1C:
            self._add(
                "INVALID_LINK_INFO_HEADER",
                "error",
                "LinkInfo size/header values are invalid",
                offset=start,
                field="LinkInfo",
                recovery="searched for StringData after invalid LinkInfo",
                evidence={"size": size, "header_size": header_size},
            )
            return {"offset": start, "status": "invalid", "declared_size": size, "header_size": header_size}, start

        end = start + size
        if end > len(self.data):
            self._add(
                "LINK_INFO_LENGTH_OUT_OF_RANGE",
                "error",
                "LinkInfoSize exceeds available bytes",
                offset=start,
                field="LinkInfoSize",
                recovery="clamped LinkInfo to available bytes",
                evidence={"declared": size, "available": len(self.data) - start},
            )
            end = len(self.data)

        relative_offsets = {}
        names = ("volume_id", "local_base_path", "common_network_relative_link", "common_path_suffix")
        for index, name in enumerate(names):
            try:
                relative_offsets[name] = self._u32(start + 12 + index * 4, f"LinkInfo.{name}Offset")
            except BoundsError:
                relative_offsets[name] = 0

        result: dict[str, Any] = {
            "offset": start,
            "declared_size": size,
            "effective_size": end - start,
            "header_size": header_size,
            "flags_raw": flags,
            "flags": [name for bit, name in ((1, "VolumeIDAndLocalBasePath"), (2, "CommonNetworkRelativeLinkAndPathSuffix")) if flags & bit],
            "offsets": relative_offsets,
        }

        for name in relative_offsets:
            rel = relative_offsets[name]
            if rel and (rel < header_size or start + rel >= end):
                self._add(
                    "LINK_INFO_OFFSET_OUT_OF_RANGE",
                    "error",
                    f"{name} offset points outside LinkInfo",
                    offset=start + 12 + names.index(name) * 4,
                    field=f"LinkInfo.{name}Offset",
                    evidence={"relative_offset": rel, "link_info_size": size},
                )

        result["local_base_path"] = self._offset_string(start, relative_offsets["local_base_path"], end)
        result["common_path_suffix"] = self._offset_string(start, relative_offsets["common_path_suffix"], end)
        if header_size >= 0x24 and start + 36 <= end:
            local_unicode = self._u32(start + 28, "LocalBasePathOffsetUnicode")
            suffix_unicode = self._u32(start + 32, "CommonPathSuffixOffsetUnicode")
            result["local_base_path_unicode"] = self._offset_string(start, local_unicode, end, unicode=True)
            result["common_path_suffix_unicode"] = self._offset_string(start, suffix_unicode, end, unicode=True)

        for name in ("local_base_path", "common_path_suffix", "local_base_path_unicode", "common_path_suffix_unicode"):
            value = result.get(name)
            if not isinstance(value, dict):
                continue
            if value.get("had_errors"):
                self._add(
                    "ENCODING_DECODE_ERROR",
                    "warning",
                    f"LinkInfo.{name} contains malformed {value.get('encoding')} data",
                    offset=value.get("offset"),
                    field=f"LinkInfo.{name}",
                    recovery="decoded with replacement while preserving raw_hex",
                )
            elif not name.endswith("_unicode") and value.get("contains_non_ascii_bytes"):
                self._add(
                    "ANSI_CODE_PAGE_UNDECLARED",
                    "info",
                    f"LinkInfo.{name} contains non-ASCII ANSI bytes without an embedded code-page identifier",
                    offset=value.get("offset"),
                    field=f"LinkInfo.{name}",
                    evidence={
                        "selected_encoding": value.get("encoding"),
                        "confidence": value.get("confidence"),
                        "candidates": value.get("candidates"),
                    },
                )
            if value.get("ambiguous"):
                self._add(
                    "ENCODING_AMBIGUOUS",
                    "info",
                    f"LinkInfo.{name} has multiple plausible decodings",
                    offset=value.get("offset"),
                    field=f"LinkInfo.{name}",
                    evidence={"candidates": value.get("candidates")},
                )

        volume_rel = relative_offsets["volume_id"]
        if volume_rel and start + volume_rel + 16 <= end:
            volume = start + volume_rel
            volume_size = self._u32(volume, "VolumeIDSize")
            if 16 <= volume_size <= end - volume:
                label_offset = self._u32(volume + 12, "VolumeLabelOffset")
                volume_result = {
                    "size": volume_size,
                    "drive_type": self._u32(volume + 4, "DriveType"),
                    "serial_number": f"{self._u32(volume + 8, 'DriveSerialNumber'):08x}",
                    "label": self._offset_string(volume, label_offset, min(end, volume + volume_size)),
                }
                if label_offset == 0x14 and volume_size >= 20:
                    unicode_label_offset = self._u32(volume + 16, "VolumeLabelOffsetUnicode")
                    volume_result["label_unicode"] = self._offset_string(
                        volume, unicode_label_offset, min(end, volume + volume_size), unicode=True
                    )
                result["volume"] = volume_result

        network_rel = relative_offsets["common_network_relative_link"]
        if network_rel and start + network_rel + 20 <= end:
            network = start + network_rel
            network_size = self._u32(network, "CommonNetworkRelativeLinkSize")
            if 20 <= network_size <= end - network:
                net_name_offset = self._u32(network + 8, "NetNameOffset")
                device_name_offset = self._u32(network + 12, "DeviceNameOffset")
                network_result = {
                    "size": network_size,
                    "flags": self._u32(network + 4, "CommonNetworkRelativeLinkFlags"),
                    "net_name": self._offset_string(network, net_name_offset, min(end, network + network_size)),
                    "device_name": self._offset_string(network, device_name_offset, min(end, network + network_size)),
                    "provider_type": self._u32(network + 16, "NetworkProviderType"),
                }
                if net_name_offset > 0x14 and network_size >= 28:
                    net_name_unicode_offset = self._u32(network + 20, "NetNameOffsetUnicode")
                    device_name_unicode_offset = self._u32(network + 24, "DeviceNameOffsetUnicode")
                    network_result["net_name_unicode"] = self._offset_string(
                        network, net_name_unicode_offset, min(end, network + network_size), unicode=True
                    )
                    network_result["device_name_unicode"] = self._offset_string(
                        network, device_name_unicode_offset, min(end, network + network_size), unicode=True
                    )
                result["network"] = network_result

        self.state.sections.append("LinkInfo")
        return result, end

    @staticmethod
    def _decoded_quality(decoded: DecodedText) -> float:
        text = decoded.text
        if not text:
            return 0.2
        printable = sum(ch.isprintable() for ch in text) / len(text)
        return printable + min(len(text), 32) / 128

    def _string_sequence(self, start: int, field_names: list[str], unicode: bool) -> tuple[dict[str, Any], int, float] | None:
        cursor = start
        result: dict[str, Any] = {}
        score = 0.0
        unit = 2 if unicode else 1
        for name in field_names:
            if cursor + 2 > len(self.data):
                return None
            count = self._u16(cursor, f"StringData.{name}.CountCharacters")
            content_start = cursor + 2
            byte_count = count * unit
            if byte_count > len(self.data) - content_start:
                return None
            raw = self.data[content_start : content_start + byte_count]
            decoded = decode_utf16le(raw) if unicode else decode_ansi(raw)
            result[name] = {
                **decoded.to_dict(),
                "offset": cursor,
                "declared_characters": count,
                "contains_non_ascii_bytes": any(byte >= 0x80 for byte in raw),
                "raw_hex": raw.hex() if len(raw) <= 256 else raw[:256].hex() + "...",
            }
            score += self._decoded_quality(decoded)
            cursor = content_start + byte_count
        return result, cursor, score

    def _parse_string_data(self, offset: int, link_flags: int) -> tuple[dict[str, Any], int]:
        names = [name for bit, name in STRING_FLAGS if link_flags & bit]
        if not names:
            return {}, offset
        unicode = bool(link_flags & 0x80)
        parsed = self._string_sequence(offset, names, unicode)
        threshold = max(0.5, len(names) * 0.45)
        recovered_from = None
        if parsed is None or parsed[2] < threshold:
            best = parsed
            best_start = offset
            stop = min(len(self.data), offset + self.recovery_scan)
            step = 2 if unicode else 1
            for candidate in range(offset + step, stop, step):
                attempt = self._string_sequence(candidate, names, unicode)
                if attempt is None:
                    continue
                if best is None or attempt[2] > best[2]:
                    best = attempt
                    best_start = candidate
                    if attempt[2] >= len(names) * 1.15:
                        break
            parsed = best
            if parsed is not None and best_start != offset:
                recovered_from = best_start

        if parsed is None:
            self._add(
                "STRING_DATA_UNRECOVERABLE",
                "error",
                "StringData counts exceed available bytes and no credible boundary was found",
                offset=offset,
                field="StringData",
            )
            return {}, offset

        values, end, score = parsed
        if recovered_from is not None:
            recovery_gap = self._capture_recovery_gap(offset, recovered_from, "StringData")
            self._add(
                "STRING_DATA_RESYNCHRONIZED",
                "error" if recovery_gap is not None and not recovery_gap["all_zero"] else "warning",
                "Recovered StringData at a later candidate boundary",
                offset=offset,
                field="StringData",
                recovery="sliding-window boundary search",
                evidence={
                    "expected_offset": offset,
                    "recovered_offset": recovered_from,
                    "score": round(score, 3),
                    "recovery_gap": recovery_gap,
                },
            )
        for name, value in values.items():
            if value["declared_characters"] > 256:
                self._add(
                    "STRING_DATA_LENGTH_OUTLIER",
                    "warning",
                    f"{name} declares {value['declared_characters']} characters",
                    offset=value["offset"],
                    field=f"StringData.{name}.CountCharacters",
                    evidence={"declared_characters": value["declared_characters"], "review_threshold": 256},
                )
            if value["had_errors"]:
                self._add(
                    "ENCODING_DECODE_ERROR",
                    "warning",
                    f"{name} contains malformed {value['encoding']} data",
                    offset=value["offset"],
                    field=f"StringData.{name}",
                    recovery="decoded with replacement while preserving raw_hex",
                )
            elif not unicode and value["contains_non_ascii_bytes"]:
                self._add(
                    "ANSI_CODE_PAGE_UNDECLARED",
                    "info",
                    f"{name} contains non-ASCII ANSI bytes but the LNK does not declare their code page",
                    offset=value["offset"],
                    field=f"StringData.{name}",
                    evidence={
                        "selected_encoding": value["encoding"],
                        "confidence": value["confidence"],
                        "candidates": value["candidates"],
                    },
                )
            elif value["ambiguous"]:
                self._add(
                    "ENCODING_AMBIGUOUS",
                    "info",
                    f"{name} has multiple plausible ANSI decodings",
                    offset=value["offset"],
                    field=f"StringData.{name}",
                    evidence={"candidates": value["candidates"]},
                )
        self.state.sections.append("StringData")
        return values, end

    def _parse_nested_id_list(self, raw: bytes, absolute_offset: int) -> dict[str, Any]:
        """Parse VistaAndAboveIDListDataBlock.IDList (no outer IDListSize field)."""
        cursor = 0
        items: list[dict[str, Any]] = []
        terminated = False
        while cursor + 2 <= len(raw) and len(items) < 4096:
            item_size = struct.unpack_from("<H", raw, cursor)[0]
            if item_size == 0:
                terminated = True
                cursor += 2
                break
            if item_size < 3:
                self._add(
                    "INVALID_VISTA_SHELL_ITEM_SIZE",
                    "error",
                    f"Vista IDList ShellItem size {item_size} is too small",
                    offset=absolute_offset + cursor,
                    field="ExtraData.VistaAndAboveIDListDataBlock.ItemIDSize",
                    recovery="stopped at the invalid ItemID and preserved the remaining bytes",
                    evidence={"declared": item_size, "available": len(raw) - cursor},
                )
                break
            if cursor + item_size > len(raw):
                available = raw[cursor:]
                item = self._parse_shell_item(available, absolute_offset + cursor, status="truncated")
                item["declared_size"] = item_size
                item["available_size"] = len(available)
                items.append(item)
                self._add(
                    "VISTA_SHELL_ITEM_LENGTH_OUT_OF_RANGE",
                    "error",
                    "Vista IDList ShellItem extends beyond its ExtraData block boundary",
                    offset=absolute_offset + cursor,
                    field="ExtraData.VistaAndAboveIDListDataBlock.ItemIDSize",
                    recovery="preserved the truncated ItemID as bounded raw evidence",
                    evidence={"declared": item_size, "available": len(available)},
                )
                cursor = len(raw)
                break
            item_raw = raw[cursor : cursor + item_size]
            items.append(self._parse_shell_item(item_raw, absolute_offset + cursor))
            cursor += item_size

        if len(items) >= 4096:
            self._add(
                "VISTA_SHELL_ITEM_LIMIT",
                "error",
                "Vista IDList ShellItem safety limit reached",
                offset=absolute_offset + cursor,
                field="ExtraData.VistaAndAboveIDListDataBlock.IDList",
            )
        if not terminated and cursor < len(raw) and len(raw) - cursor < 2:
            self._add(
                "TRUNCATED_VISTA_ID_LIST_TERMINAL",
                "error",
                "Vista IDList ends with an incomplete ItemIDSize or terminal field",
                offset=absolute_offset + cursor,
                field="ExtraData.VistaAndAboveIDListDataBlock.IDList",
                recovery="preserved the trailing byte as raw evidence",
                evidence={"available": len(raw) - cursor},
            )
        if not terminated and not any(
            anomaly.field == "ExtraData.VistaAndAboveIDListDataBlock.ItemIDSize"
            and anomaly.offset is not None
            and absolute_offset <= anomaly.offset < absolute_offset + len(raw)
            for anomaly in self.anomalies
        ):
            self._add(
                "MISSING_VISTA_ID_LIST_TERMINAL",
                "warning",
                "VistaAndAboveIDListDataBlock has no terminal ItemID",
                offset=absolute_offset + cursor,
                field="ExtraData.VistaAndAboveIDListDataBlock.IDList",
                evidence={"payload_size": len(raw)},
            )

        trailing = raw[cursor:] if terminated else raw[cursor:]
        if terminated and trailing:
            self._add(
                "VISTA_ID_LIST_TRAILING_BYTES",
                "warning",
                "Bytes remain in VistaAndAboveIDListDataBlock after its terminal ItemID",
                offset=absolute_offset + cursor,
                field="ExtraData.VistaAndAboveIDListDataBlock.IDList",
                evidence={
                    "size": len(trailing),
                    "sha256": hashlib.sha256(trailing).hexdigest(),
                    "raw_preview_hex": trailing[:96].hex(),
                },
            )
        return {
            "offset": absolute_offset,
            "payload_size": len(raw),
            "effective_size": cursor,
            "terminated": terminated,
            "items": items,
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "raw_preview_hex": raw[:96].hex(),
            "trailing_size": len(trailing),
            "trailing_sha256": hashlib.sha256(trailing).hexdigest() if trailing else None,
            "trailing_preview_hex": trailing[:96].hex(),
        }

    def _parse_property_store(self, payload: bytes, absolute_offset: int) -> dict[str, Any]:
        storages: list[dict[str, Any]] = []
        historical_paths: list[str] = []
        cursor = 0
        while cursor + 4 <= len(payload) and len(storages) < 128:
            storage_size = struct.unpack_from("<I", payload, cursor)[0]
            if storage_size == 0:
                break
            remaining = len(payload) - cursor
            if storage_size < 24 or storage_size > remaining:
                signature_offset = payload.find(b"1SPS", cursor + 5)
                recovered = signature_offset - 4 if signature_offset >= cursor + 4 else None
                if recovered is not None:
                    recovered_size = struct.unpack_from("<I", payload, recovered)[0]
                    if recovered_size < 24 or recovered_size > len(payload) - recovered:
                        recovered = None
                self._add(
                    "PROPERTY_STORE_LENGTH_OUT_OF_RANGE",
                    "warning" if recovered is not None else "error",
                    "Serialized property storage exceeds its PropertyStoreDataBlock boundary",
                    offset=absolute_offset + cursor,
                    field="ExtraData.PropertyStore.StorageSize",
                    recovery="resynchronized at the next 1SPS storage" if recovered is not None else "stopped property decoding and preserved the block bytes",
                    evidence={"declared": storage_size, "remaining": remaining, "recovered_offset": absolute_offset + recovered if recovered is not None else None},
                )
                if recovered is None:
                    break
                cursor = recovered
                continue
            storage_raw = payload[cursor : cursor + storage_size]
            version = storage_raw[4:8]
            try:
                fmtid = str(uuid.UUID(bytes_le=storage_raw[8:24])).lower()
            except ValueError:
                fmtid = None
            storage: dict[str, Any] = {
                "offset": absolute_offset + cursor,
                "size": storage_size,
                "version": version.decode("ascii", errors="replace"),
                "format_id": fmtid,
                "properties": [],
                "raw_sha256": hashlib.sha256(storage_raw).hexdigest(),
            }
            if version != b"1SPS":
                storage["status"] = "unsupported_version"
                storages.append(storage)
                cursor += storage_size
                continue
            prop_cursor = 24
            prop_end = storage_size - 4 if storage_size >= 28 else storage_size
            while prop_cursor + 9 <= prop_end and len(storage["properties"]) < 1024:
                value_size = struct.unpack_from("<I", storage_raw, prop_cursor)[0]
                if value_size == 0:
                    break
                if value_size < 9 or prop_cursor + value_size > prop_end:
                    self._add(
                        "PROPERTY_VALUE_LENGTH_OUT_OF_RANGE",
                        "warning",
                        "A serialized property value exceeds its storage boundary",
                        offset=absolute_offset + cursor + prop_cursor,
                        field="ExtraData.PropertyStore.PropertyValueSize",
                        evidence={"declared": value_size, "remaining": prop_end - prop_cursor},
                    )
                    break
                property_id = struct.unpack_from("<I", storage_raw, prop_cursor + 4)[0]
                value_type = struct.unpack_from("<H", storage_raw, prop_cursor + 9)[0] if value_size >= 13 else None
                prop: dict[str, Any] = {
                    "offset": absolute_offset + cursor + prop_cursor,
                    "size": value_size,
                    "id": property_id,
                    "value_type": f"0x{value_type:04X}" if value_type is not None else None,
                }
                if fmtid == PROPERTY_STORE_SHELL_DETAILS and property_id == 30:
                    prop["name"] = "ParsingPath"
                if value_type == 0x001F and value_size >= 17:
                    char_count = struct.unpack_from("<I", storage_raw, prop_cursor + 13)[0]
                    byte_count = min(char_count * 2, value_size - 17)
                    text_value = decode_utf16le(storage_raw[prop_cursor + 17 : prop_cursor + 17 + byte_count]).text.rstrip("\x00")
                    prop["value"] = text_value
                    if prop.get("name") == "ParsingPath" and text_value:
                        historical_paths.append(text_value)
                elif value_type == 0x001E and value_size >= 17:
                    byte_count = min(struct.unpack_from("<I", storage_raw, prop_cursor + 13)[0], value_size - 17)
                    prop["value"] = decode_ansi(storage_raw[prop_cursor + 17 : prop_cursor + 17 + byte_count].rstrip(b"\x00")).text
                storage["properties"].append(prop)
                prop_cursor += value_size
            storages.append(storage)
            cursor += storage_size
        return {
            "payload_size": len(payload),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "storage_signature_offsets": [
                index for index in range(0, max(0, len(payload) - 3)) if payload[index : index + 4] == b"1SPS"
            ][:128],
            "storages": storages,
            "historical_target_paths": list(dict.fromkeys(historical_paths)),
        }

    def _parse_extra_block(self, offset: int, size: int, signature: int) -> dict[str, Any]:
        end = offset + size
        raw = self.data[offset:end]
        block: dict[str, Any] = {
            "offset": offset,
            "size": size,
            "signature": f"0x{signature:08X}",
            "type": EXTRA_SIGNATURES.get(signature, "UnknownExtraDataBlock"),
            "strings": extract_strings(raw),
            "raw_preview_hex": raw[:96].hex(),
        }
        if signature in (0xA0000001, 0xA0000006, 0xA0000007) and size >= 0x314:
            ansi = decode_ansi(raw[8 : 8 + 260].split(b"\x00", 1)[0])
            unicode_value = decode_utf16le(raw[8 + 260 : 8 + 260 + 520])
            field_prefix = "darwin_data" if signature == 0xA0000006 else "target"
            block[f"{field_prefix}_ansi"] = ansi.to_dict()
            block[f"{field_prefix}_unicode"] = unicode_value.to_dict()
        elif signature == 0xA0000002 and size >= 0xCC:
            block["console"] = {
                "fill_attributes": struct.unpack_from("<H", raw, 8)[0],
                "popup_fill_attributes": struct.unpack_from("<H", raw, 10)[0],
                "screen_buffer_size": list(struct.unpack_from("<hh", raw, 12)),
                "window_size": list(struct.unpack_from("<hh", raw, 16)),
                "window_origin": list(struct.unpack_from("<hh", raw, 20)),
                "font_size": list(struct.unpack_from("<hh", raw, 32)),
                "font_family": struct.unpack_from("<I", raw, 36)[0],
                "font_weight": struct.unpack_from("<I", raw, 40)[0],
                "face_name": decode_utf16le(raw[44:108]).text.split("\x00", 1)[0],
                "cursor_size": struct.unpack_from("<I", raw, 108)[0],
                "full_screen": bool(struct.unpack_from("<I", raw, 112)[0]),
                "quick_edit": bool(struct.unpack_from("<I", raw, 116)[0]),
                "insert_mode": bool(struct.unpack_from("<I", raw, 120)[0]),
                "auto_position": bool(struct.unpack_from("<I", raw, 124)[0]),
                "history_buffer_size": struct.unpack_from("<I", raw, 128)[0],
                "number_of_history_buffers": struct.unpack_from("<I", raw, 132)[0],
                "history_no_dup": bool(struct.unpack_from("<I", raw, 136)[0]),
                "color_table": list(struct.unpack_from("<16I", raw, 140)),
            }
        elif signature == 0xA0000003 and size >= 0x60:
            block["machine_id"] = decode_ansi(raw[16:32].split(b"\x00", 1)[0]).text
            block["droid_volume_hex"] = raw[32:48].hex()
            block["droid_file_hex"] = raw[48:64].hex()
            block["birth_droid_volume_hex"] = raw[64:80].hex()
            block["birth_droid_file_hex"] = raw[80:96].hex()
            tracker_guids = {
                "droid_file": raw[48:64],
                "birth_droid_file": raw[80:96],
            }
            for field_name, guid_raw in tracker_guids.items():
                guid = uuid.UUID(bytes_le=guid_raw)
                node_prefix = f"{guid.node:012x}"[:6]
                if node_prefix in VM_MAC_PREFIXES:
                    self._add(
                        "TRACKER_VM_MAC_PREFIX",
                        "info",
                        "Tracker GUID contains a MAC prefix associated with virtualization",
                        offset=offset + (48 if field_name == "droid_file" else 80),
                        field=f"ExtraData.TrackerDataBlock.{field_name}",
                        evidence={"guid": str(guid), "mac_prefix": node_prefix, "vendor": VM_MAC_PREFIXES[node_prefix]},
                    )
        elif signature == 0xA0000004 and size >= 12:
            block["code_page"] = struct.unpack_from("<I", raw, 8)[0]
        elif signature == 0xA0000005 and size >= 16:
            block["special_folder_id"] = struct.unpack_from("<I", raw, 8)[0]
            block["id_list_offset"] = struct.unpack_from("<I", raw, 12)[0]
        elif signature == 0xA000000B and size >= 28:
            block["known_folder_guid_hex"] = raw[8:24].hex()
            block["id_list_offset"] = struct.unpack_from("<I", raw, 24)[0]
        elif signature == 0xA0000008 and size > 10:
            block["layer_name"] = decode_utf16le(raw[8:]).text.split("\x00", 1)[0]
        elif signature == 0xA0000009 and size >= 12:
            payload = raw[8:]
            block["property_store"] = self._parse_property_store(payload, offset + 8)
        elif signature == 0xA000000C and size >= 10:
            block["nested_id_list"] = self._parse_nested_id_list(raw[8:], offset + 8)
        return block

    def _find_extra_block(self, start: int) -> int | None:
        stop = min(len(self.data) - 7, start + self.recovery_scan)
        for offset in range(start, max(start, stop)):
            size = struct.unpack_from("<I", self.data, offset)[0]
            if size == 0:
                return offset
            if 8 <= size <= len(self.data) - offset:
                signature = struct.unpack_from("<I", self.data, offset + 4)[0]
                if signature in EXTRA_SIGNATURES:
                    return offset
        return None

    def _parse_extra_data(self, offset: int) -> tuple[list[dict[str, Any]], int, dict[str, Any] | None]:
        blocks: list[dict[str, Any]] = []
        cursor = offset
        terminator = None
        iterations = 0
        while cursor + 4 <= len(self.data) and iterations < 4096:
            iterations += 1
            size = self._u32(cursor, "ExtraData.BlockSize")
            if size == 0:
                terminator = cursor
                cursor += 4
                break
            if size < 8:
                recovered = self._find_extra_block(cursor + 1)
                recovery_gap = self._capture_recovery_gap(cursor, recovered, "ExtraData") if recovered is not None else None
                self._add(
                    "INVALID_EXTRA_BLOCK_SIZE",
                    "error",
                    f"ExtraData block size {size} is smaller than 8",
                    offset=cursor,
                    field="ExtraData.BlockSize",
                    recovery="resynchronized at next plausible block" if recovered is not None else None,
                    evidence={"declared": size, "recovered_offset": recovered, "recovery_gap": recovery_gap},
                )
                if recovered is None:
                    break
                cursor = recovered
                continue
            if cursor + size > len(self.data):
                self._add(
                    "EXTRA_BLOCK_LENGTH_OUT_OF_RANGE",
                    "error",
                    "ExtraData block extends beyond EOF",
                    offset=cursor,
                    field="ExtraData.BlockSize",
                    recovery="preserved truncated raw block",
                    evidence={"declared": size, "available": len(self.data) - cursor},
                )
                raw = self.data[cursor:]
                blocks.append(
                    {
                        "offset": cursor,
                        "declared_size": size,
                        "available_size": len(raw),
                        "status": "truncated",
                        "raw_preview_hex": raw[:96].hex(),
                    }
                )
                cursor = len(self.data)
                break
            signature = self._u32(cursor + 4, "ExtraData.BlockSignature")
            block = self._parse_extra_block(cursor, size, signature)
            if signature not in EXTRA_SIGNATURES:
                self._add(
                    "UNSUPPORTED_EXTRA_BLOCK",
                    "info",
                    f"Unknown ExtraData signature 0x{signature:08X}; raw bytes preserved",
                    offset=cursor + 4,
                    field="ExtraData.BlockSignature",
                    evidence={"size": size},
                )
            blocks.append(block)
            cursor += size

        if iterations >= 4096:
            self._add("EXTRA_BLOCK_LIMIT", "error", "ExtraData block safety limit reached", offset=cursor, field="ExtraData")
        if terminator is None:
            self._add(
                "MISSING_TERMINAL_BLOCK",
                "warning",
                "No four-byte TerminalBlock was observed before EOF",
                offset=cursor,
                field="ExtraData.TerminalBlock",
            )

        overlay = None
        if terminator is not None and cursor < len(self.data):
            raw_overlay = self.data[cursor:]
            overlay = {
                "offset": cursor,
                "size": len(raw_overlay),
                "sha256": hashlib.sha256(raw_overlay).hexdigest(),
                "entropy": _entropy(raw_overlay),
                "all_zero": not any(raw_overlay),
                "magic_hex": raw_overlay[:16].hex(),
                "strings": extract_strings(raw_overlay),
            }
            if any(raw_overlay):
                self._add(
                    "PAYLOAD_BEYOND_TERMINATOR",
                    "warning",
                    f"{len(raw_overlay)} non-zero byte(s) follow the TerminalBlock",
                    offset=cursor,
                    field="Overlay",
                    evidence={"size": len(raw_overlay), "sha256": overlay["sha256"]},
                )
            else:
                self._add(
                    "PADDING_BEYOND_TERMINATOR",
                    "info",
                    f"{len(raw_overlay)} zero byte(s) follow the TerminalBlock",
                    offset=cursor,
                    field="Overlay",
                    evidence={"size": len(raw_overlay)},
                )
        if blocks or terminator is not None:
            self.state.sections.append("ExtraData")
        return blocks, cursor, overlay

    def _add_context_anomalies(
        self,
        header: dict[str, Any],
        link_info: dict[str, Any] | None,
        extra_data: list[dict[str, Any]],
    ) -> None:
        show_command = header.get("show_command")
        if show_command == 7:
            self._add(
                "SHOW_COMMAND_MINIMIZED_NO_ACTIVATE",
                "info",
                "ShowCommand requests a minimized window without activation; it does not suppress the window",
                offset=60,
                field="ShellLinkHeader.ShowCommand",
                evidence={"value": show_command, "name": "SW_SHOWMINNOACTIVE"},
            )
        elif show_command not in (1, 3, 7):
            self._add(
                "UNUSUAL_SHOW_COMMAND",
                "warning",
                "ShowCommand is outside the values defined for ShellLinkHeader",
                offset=60,
                field="ShellLinkHeader.ShowCommand",
                evidence={"value": show_command, "expected": [1, 3, 7]},
            )

        present_types = {block.get("type") for block in extra_data}
        expected_blocks = {
            "HasExpString": "EnvironmentVariableDataBlock",
            "HasDarwinID": "DarwinDataBlock",
            "HasExpIcon": "IconEnvironmentDataBlock",
        }
        link_flags = set(header.get("link_flags", []))
        for flag, block_type in expected_blocks.items():
            if flag in link_flags and block_type not in present_types:
                self._add(
                    "LINK_FLAG_EXTRA_BLOCK_MISSING",
                    "warning",
                    f"{flag} is set but {block_type} is absent",
                    field="ShellLinkHeader.LinkFlags",
                    evidence={"flag": flag, "expected_block": block_type},
                )

        current = ""
        if link_info:
            for field in ("local_base_path_unicode", "local_base_path"):
                value = link_info.get(field)
                if isinstance(value, dict) and value.get("text"):
                    current = value["text"]
                    break
        historical = [
            path
            for block in extra_data
            for path in block.get("property_store", {}).get("historical_target_paths", [])
            if path
        ]
        if current and historical:
            normalized_current = ntpath.normcase(ntpath.normpath(os.path.expandvars(current))).rstrip("\\")
            mismatches = [
                path
                for path in historical
                if ntpath.normcase(ntpath.normpath(os.path.expandvars(path))).rstrip("\\") != normalized_current
            ]
            if mismatches:
                self._add(
                    "TARGET_HISTORY_MISMATCH",
                    "warning",
                    "PropertyStore ParsingPath differs from the current LinkInfo target",
                    field="ExtraData.PropertyStore.ParsingPath",
                    evidence={"current_target": current, "historical_targets": mismatches[:8]},
                )

    def parse_bytes(self, data: bytes, *, source_path: str | None = None) -> dict[str, Any]:
        if len(data) > self.max_file_size:
            raise ValueError(f"file exceeds safety limit ({len(data)} > {self.max_file_size})")
        self.data = data
        self.anomalies = []
        self.recovery_gaps = []
        self.state = ParseState()
        source_name = os.path.basename(source_path) if source_path else None
        result: dict[str, Any] = {
            "schema_version": "2.0",
            "engine_version": __version__,
            "source": {
                "path": source_path,
                "name": source_name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            "recovery_gaps": self.recovery_gaps,
        }

        header = self._parse_header()
        result["header"] = header
        if header is None:
            result["fallback_strings"] = extract_strings(data)
            self.state.partial = True
            self.state.bytes_consumed = min(len(data), HEADER_SIZE)
            result["parse"] = self.state.to_dict()
            result["anomalies"] = [anomaly.to_dict() for anomaly in self.anomalies]
            return result

        link_flags = header["link_flags_raw"]
        cursor = HEADER_SIZE
        id_list = None
        link_info = None
        string_data: dict[str, Any] = {}

        if link_flags & 0x1:
            id_list, cursor = self._parse_id_list(cursor, link_flags)
        if link_flags & 0x2 and not link_flags & 0x100:
            if not self._plausible_link_info(cursor):
                recovered = self._find_link_info(cursor)
                if recovered is not None and recovered != cursor:
                    recovery_gap = self._capture_recovery_gap(cursor, recovered, "LinkInfo")
                    self._add(
                        "LINK_INFO_RESYNCHRONIZED",
                        "error" if recovery_gap is not None and not recovery_gap["all_zero"] else "warning",
                        "Recovered LinkInfo at a later candidate boundary",
                        offset=cursor,
                        field="LinkInfo",
                        recovery="sliding-window structural search",
                        evidence={
                            "expected_offset": cursor,
                            "recovered_offset": recovered,
                            "recovery_gap": recovery_gap,
                        },
                    )
                    cursor = recovered
            link_info, new_cursor = self._parse_link_info(cursor)
            if new_cursor > cursor:
                cursor = new_cursor

        string_data, new_cursor = self._parse_string_data(cursor, link_flags)
        if new_cursor > cursor:
            cursor = new_cursor

        extra_start = cursor
        if cursor + 4 <= len(data):
            initial_size = self._u32(cursor, "ExtraData.BlockSize")
            plausible = initial_size == 0 or (8 <= initial_size <= len(data) - cursor)
            if not plausible:
                recovered = self._find_extra_block(cursor)
                if recovered is not None and recovered != cursor:
                    recovery_gap = self._capture_recovery_gap(cursor, recovered, "ExtraData")
                    self._add(
                        "EXTRA_DATA_RESYNCHRONIZED",
                        "error" if recovery_gap is not None and not recovery_gap["all_zero"] else "warning",
                        "Recovered ExtraData at a later candidate boundary",
                        offset=cursor,
                        field="ExtraData",
                        recovery="sliding-window block search",
                        evidence={
                            "expected_offset": cursor,
                            "recovered_offset": recovered,
                            "recovery_gap": recovery_gap,
                        },
                    )
                    extra_start = recovered
        extra_data, cursor, overlay = self._parse_extra_data(extra_start)
        self._add_context_anomalies(header, link_info, extra_data)

        self.state.bytes_consumed = cursor
        self.state.partial = any(anomaly.severity == "error" for anomaly in self.anomalies)
        self.state.complete = self.state.recognized_lnk and not self.state.partial
        result.update(
            {
                "link_target_id_list": id_list,
                "link_info": link_info,
                "string_data": string_data,
                "extra_data": extra_data,
                "overlay": overlay,
                "fallback_strings": extract_strings(data),
                "parse": self.state.to_dict(),
                "anomalies": [anomaly.to_dict() for anomaly in self.anomalies],
            }
        )
        return result

    def parse_file(self, path: str | os.PathLike[str]) -> dict[str, Any]:
        path_obj = Path(path)
        size = path_obj.stat().st_size
        if size > self.max_file_size:
            raise ValueError(f"file exceeds safety limit ({size} > {self.max_file_size})")
        return self.parse_bytes(path_obj.read_bytes(), source_path=str(path_obj.resolve()))


def analyze_file(
    path: str | os.PathLike[str],
    *,
    max_file_size: int = MAX_FILE_SIZE,
    recovery_scan: int = MAX_RECOVERY_SCAN,
    environment: Mapping[str, str] | None = None,
    knowledge: Any = None,
) -> dict[str, Any]:
    """Parse and statically enrich one LNK without resolving or executing its target."""
    from .semantics import enrich_analysis
    from .taxonomy import enrich_taxonomy

    parser = LNKParser(max_file_size=max_file_size, recovery_scan=recovery_scan)
    result = parser.parse_file(path)
    enrich_analysis(result)
    enrich_taxonomy(result, environment=environment)
    if knowledge is not None:
        from .knowledge import evaluate_knowledge

        result["knowledge"] = evaluate_knowledge(result, knowledge)
    return result
