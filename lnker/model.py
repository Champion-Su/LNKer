from __future__ import annotations

from dataclasses import asdict, dataclass, field as dataclass_field
from typing import Any


@dataclass
class Anomaly:
    code: str
    severity: str
    message: str
    offset: int | None = None
    field: str | None = None
    recovery: str | None = None
    evidence: dict[str, Any] = dataclass_field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {key: value for key, value in asdict(self).items() if value not in (None, {}, [])}


@dataclass
class ParseState:
    recognized_lnk: bool = False
    complete: bool = False
    partial: bool = False
    recovered: bool = False
    sections: list[str] = dataclass_field(default_factory=list)
    bytes_consumed: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BoundsError(ValueError):
    def __init__(self, offset: int, needed: int, available: int, field_name: str):
        self.offset = offset
        self.needed = needed
        self.available = available
        self.field_name = field_name
        super().__init__(
            f"{field_name} needs {needed} byte(s) at 0x{offset:X}, only {available} available"
        )
