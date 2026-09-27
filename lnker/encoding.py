from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


ANSI_CANDIDATES = ("utf-8", "gb18030", "cp1252", "cp1251", "shift_jis")


@dataclass(frozen=True)
class DecodedText:
    text: str
    encoding: str
    confidence: float
    ambiguous: bool
    candidates: tuple[tuple[str, float], ...]
    had_errors: bool = False

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "encoding": self.encoding,
            "confidence": self.confidence,
            "ambiguous": self.ambiguous,
            "candidates": [
                {"encoding": encoding, "score": score}
                for encoding, score in self.candidates
            ],
            "had_errors": self.had_errors,
        }


def _text_score(text: str, encoding: str) -> float:
    if not text:
        return 1.0
    printable = sum(ch.isprintable() or ch in "\t\r\n" for ch in text) / len(text)
    controls = sum(unicodedata.category(ch) == "Cc" and ch not in "\t\r\n" for ch in text)
    replacement = text.count("\ufffd")
    mojibake = sum(ch in "ÃÂÐÑÊÎÏÒÕÖ×ØÙÚÛÜÝÞß" for ch in text)
    path_signal = len(re.findall(r"(?i)(?:[a-z]:\\|\\\\|\.exe\b|\.dll\b|\.lnk\b|%[a-z_]+%)", text))

    score = printable * 2.0 + min(path_signal, 3) * 0.12
    score -= controls * 0.35 + replacement * 0.5
    if mojibake >= 2 and encoding in {"cp1251", "cp1252"}:
        score -= 0.12
    if encoding == "utf-8":
        score += 0.08
    return score


def decode_ansi(raw: bytes) -> DecodedText:
    if not raw:
        return DecodedText("", "ascii", 1.0, False, (("ascii", 1.0),))
    if all(byte < 0x80 for byte in raw):
        return DecodedText(raw.decode("ascii"), "ascii", 1.0, False, (("ascii", 1.0),))

    scored: list[tuple[str, float, str]] = []
    for encoding in ANSI_CANDIDATES:
        try:
            text = raw.decode(encoding, errors="strict")
        except UnicodeDecodeError:
            continue
        scored.append((encoding, _text_score(text, encoding), text))

    if not scored:
        text = raw.decode("utf-8", errors="replace")
        return DecodedText(text, "utf-8-replacement", 0.0, True, (), True)

    scored.sort(key=lambda item: item[1], reverse=True)
    best_encoding, best_score, best_text = scored[0]
    second_score = scored[1][1] if len(scored) > 1 else best_score - 1.0
    margin = max(0.0, best_score - second_score)
    ambiguous = margin < 0.12 and len(scored) > 1
    confidence = round(
        min(0.49, 0.35 + margin) if ambiguous else min(1.0, 0.45 + margin),
        3,
    )
    candidates = tuple((encoding, round(score, 3)) for encoding, score, _ in scored[:4])
    return DecodedText(best_text, best_encoding, confidence, ambiguous, candidates)


def decode_utf16le(raw: bytes) -> DecodedText:
    had_errors = len(raw) % 2 == 1
    if had_errors:
        raw = raw[:-1]
    try:
        text = raw.decode("utf-16-le", errors="strict")
    except UnicodeDecodeError:
        text = raw.decode("utf-16-le", errors="replace")
        had_errors = True
    return DecodedText(
        text=text.rstrip("\x00"),
        encoding="utf-16-le",
        confidence=0.5 if had_errors else 1.0,
        ambiguous=False,
        candidates=(("utf-16-le", 1.0 if not had_errors else 0.5),),
        had_errors=had_errors,
    )


def extract_strings(raw: bytes, minimum: int = 4, limit: int = 64) -> list[str]:
    """Extract bounded ASCII and UTF-16LE strings for resilient fallback output."""
    values: list[str] = []
    for match in re.finditer(rb"[\x20-\x7e]{%d,}" % minimum, raw):
        values.append(match.group().decode("ascii", errors="replace"))
        if len(values) >= limit:
            return values
    wide_pattern = rb"(?:[\x20-\x7e]\x00){%d,}" % minimum
    for match in re.finditer(wide_pattern, raw):
        values.append(match.group().decode("utf-16-le", errors="replace"))
        if len(values) >= limit:
            break
    return values
