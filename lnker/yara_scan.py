"""Optional, static YARA scanning for LNKer analysis results.

The module deliberately treats a missing or unusable yara-python backend as a
structured state.  Callers must not interpret ``unavailable`` or
``compile_error`` as a clean scan.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, Iterable


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"hex": value[:64].hex(), "truncated": len(value) > 64}
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    return str(value)


def _resolve_rule_files(
    paths: Iterable[str | Path], *, extensions: tuple[str, ...] = (".yar", ".yara")
) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    errors: list[str] = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if not path.exists():
            errors.append(f"Rule path does not exist: {path}")
            continue
        if path.is_dir():
            candidates = [candidate for extension in extensions for candidate in path.rglob(f"*{extension}")]
            files.extend(candidate for candidate in candidates if candidate.is_file())
        elif path.is_file():
            files.append(path)
        else:
            errors.append(f"Rule path is not a regular file or directory: {path}")

    unique: dict[str, Path] = {}
    for path in files:
        resolved = path.resolve()
        unique[str(resolved).casefold()] = resolved
    return sorted(unique.values(), key=lambda item: str(item).casefold()), errors


def _string_instances(match: Any, limit: int = 100) -> list[dict[str, Any]]:
    """Normalize both yara-python 3.x and 4.x string-match APIs."""
    instances: list[dict[str, Any]] = []
    for string_match in getattr(match, "strings", ()):
        if len(instances) >= limit:
            break
        if isinstance(string_match, tuple) and len(string_match) >= 3:
            offset, identifier, data = string_match[:3]
            raw = bytes(data) if not isinstance(data, bytes) else data
            instances.append(
                {
                    "identifier": str(identifier),
                    "offset": int(offset),
                    "data_hex": raw[:64].hex(),
                    "data_truncated": len(raw) > 64,
                }
            )
            continue

        identifier = str(getattr(string_match, "identifier", ""))
        for instance in getattr(string_match, "instances", ()):
            if len(instances) >= limit:
                break
            data = getattr(instance, "matched_data", b"")
            raw = bytes(data) if not isinstance(data, bytes) else data
            instances.append(
                {
                    "identifier": identifier,
                    "offset": int(getattr(instance, "offset", 0)),
                    "data_hex": raw[:64].hex(),
                    "data_truncated": len(raw) > 64,
                }
            )
    return instances


class YaraScanner:
    """Compile a rule set once, then perform file-only static scans."""

    def __init__(self, rule_paths: Iterable[str | Path], *, timeout_seconds: int = 10):
        self.timeout_seconds = max(1, int(timeout_seconds))
        self.rule_files, path_errors = _resolve_rule_files(rule_paths)
        self._compiled = None
        self.status: dict[str, Any] = {
            "status": "initializing",
            "backend": "yara-python",
            "backend_version": None,
            "rule_files": [str(path) for path in self.rule_files],
            "errors": path_errors,
        }
        if path_errors:
            self.status["status"] = "configuration_error"
            return
        if not self.rule_files:
            self.status.update(
                {
                    "status": "configuration_error",
                    "errors": ["No classic YARA .yar or .yara rule files were found"],
                }
            )
            return

        try:
            import yara  # type: ignore
        except ImportError:
            self.status.update(
                {
                    "status": "unavailable",
                    "backend": None,
                    "errors": ["yara-python is not installed; the file was not scanned with YARA"],
                }
            )
            return

        self.status["backend_version"] = getattr(yara, "__version__", None)
        namespace_paths = {f"lnker_{index:04d}": path for index, path in enumerate(self.rule_files)}
        include_paths: dict[tuple[str, str], Path] = {}

        def include_source(requested: str, filename: str | None, namespace: str) -> str:
            root = namespace_paths[namespace]
            parent = include_paths.get((namespace, filename), root).parent if filename else root.parent
            path = (parent / requested).resolve()
            include_paths[(namespace, requested)] = path
            include_paths[(namespace, str(path))] = path
            return path.read_text(encoding="utf-8-sig")

        try:
            if all(str(path).isascii() for path in self.rule_files):
                compile_inputs = {"filepaths": {name: str(path) for name, path in namespace_paths.items()}}
            else:
                sources = {name: path.read_text(encoding="utf-8-sig") for name, path in namespace_paths.items()}
                compile_inputs = {"sources": sources, "include_callback": include_source}
            try:
                self._compiled = yara.compile(**compile_inputs, error_on_warning=True)
            except TypeError:
                # error_on_warning is unavailable in older yara-python builds.
                self._compiled = yara.compile(**compile_inputs)
        except Exception as exc:  # optional dependency, exact exception type varies
            self.status.update(
                {
                    "status": "compile_error",
                    "errors": [f"{type(exc).__name__}: {exc}"],
                }
            )
            return
        self.status["status"] = "ready"

    @property
    def ready(self) -> bool:
        return self.status.get("status") == "ready" and self._compiled is not None

    def scan_file(self, path: str | Path) -> dict[str, Any]:
        base = {
            "requested": True,
            "static_only": True,
            "backend": self.status.get("backend"),
            "backend_version": self.status.get("backend_version"),
            "rule_files": list(self.status.get("rule_files", [])),
            "matches": [],
            "errors": list(self.status.get("errors", [])),
        }
        if not self.ready:
            base["status"] = self.status.get("status", "unavailable")
            return base

        try:
            sample_path = Path(path).resolve()
            if str(sample_path).isascii():
                matches = self._compiled.match(filepath=str(sample_path), timeout=self.timeout_seconds)
            else:
                # Native Windows path handling varies across yara-python builds.
                with sample_path.open("rb") as handle:
                    data = handle.read(256 * 1024 * 1024 + 1)
                if len(data) > 256 * 1024 * 1024:
                    raise ValueError("Unicode-path scan exceeds the 256 MiB in-memory limit")
                matches = self._compiled.match(data=data, timeout=self.timeout_seconds)
        except Exception as exc:  # TimeoutError and yara.Error differ across versions
            base.update(
                {
                    "status": "scan_error",
                    "errors": [f"{type(exc).__name__}: {exc}"],
                }
            )
            return base

        normalized = []
        for match in matches:
            normalized.append(
                {
                    "rule": str(getattr(match, "rule", "")),
                    "namespace": str(getattr(match, "namespace", "")),
                    "tags": [str(tag) for tag in getattr(match, "tags", ())],
                    "meta": _json_safe(getattr(match, "meta", {})),
                    "strings": _string_instances(match),
                }
            )
        base.update({"status": "completed", "matches": normalized, "match_count": len(normalized)})
        return base


class YaraXScanner:
    """Compile YARA-X rules once and scan with module-aware LNK conditions."""

    def __init__(self, rule_paths: Iterable[str | Path], *, timeout_seconds: int = 10):
        self.timeout_seconds = max(1, int(timeout_seconds))
        self.rule_files, path_errors = _resolve_rule_files(rule_paths, extensions=(".yarax",))
        self._compiled = None
        self._yara_x = None
        self.status: dict[str, Any] = {
            "status": "initializing",
            "backend": "yara-x-python",
            "backend_version": None,
            "rule_files": [str(path) for path in self.rule_files],
            "errors": path_errors,
        }
        if path_errors:
            self.status["status"] = "configuration_error"
            return
        if not self.rule_files:
            self.status.update(
                {
                    "status": "configuration_error",
                    "errors": ["No YARA-X .yarax rule files were found"],
                }
            )
            return
        try:
            import yara_x  # type: ignore
        except ImportError:
            self.status.update(
                {
                    "status": "unavailable",
                    "backend": None,
                    "errors": ["yara-x is not installed; the file was not scanned with YARA-X"],
                }
            )
            return
        self._yara_x = yara_x
        try:
            self.status["backend_version"] = version("yara-x")
        except PackageNotFoundError:
            self.status["backend_version"] = None
        try:
            compiler = yara_x.Compiler()
            for path in self.rule_files:
                compiler.add_source(path.read_text(encoding="utf-8"), origin=str(path))
            self._compiled = compiler.build()
        except Exception as exc:
            self.status.update(
                {
                    "status": "compile_error",
                    "errors": [f"{type(exc).__name__}: {exc}"],
                }
            )
            return
        self.status["status"] = "ready"

    @property
    def ready(self) -> bool:
        return self.status.get("status") == "ready" and self._compiled is not None

    def scan_file(self, path: str | Path) -> dict[str, Any]:
        base = {
            "requested": True,
            "static_only": True,
            "backend": self.status.get("backend"),
            "backend_version": self.status.get("backend_version"),
            "rule_files": list(self.status.get("rule_files", [])),
            "matches": [],
            "errors": list(self.status.get("errors", [])),
        }
        if not self.ready:
            base["status"] = self.status.get("status", "unavailable")
            return base
        try:
            scanner = self._yara_x.Scanner(self._compiled)
            scanner.set_timeout(self.timeout_seconds)
            result = scanner.scan_file(str(Path(path).resolve()))
        except Exception as exc:
            base.update(
                {
                    "status": "scan_error",
                    "errors": [f"{type(exc).__name__}: {exc}"],
                }
            )
            return base
        normalized = []
        for rule in result.matching_rules:
            normalized.append(
                {
                    "rule": str(rule.identifier),
                    "namespace": str(rule.namespace or ""),
                    "tags": [str(tag) for tag in rule.tags],
                    "meta": _json_safe(rule.metadata),
                }
            )
        base.update({"status": "completed", "matches": normalized, "match_count": len(normalized)})
        return base


def not_requested_result() -> dict[str, Any]:
    return {
        "requested": False,
        "static_only": True,
        "status": "not_requested",
        "backend": None,
        "matches": [],
        "errors": [],
    }
