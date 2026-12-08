from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from urllib.parse import quote, quote_plus


def encoded_secret_forms(secret: str) -> tuple[bytes, ...]:
    raw = secret.encode("utf-8")
    standard_base64 = base64.b64encode(raw)
    urlsafe_base64 = base64.urlsafe_b64encode(raw)
    hexadecimal = raw.hex().encode("ascii")
    forms = {
        raw,
        standard_base64,
        standard_base64.rstrip(b"="),
        urlsafe_base64,
        urlsafe_base64.rstrip(b"="),
        hexadecimal,
        hexadecimal.upper(),
        quote(secret, safe="").encode("ascii"),
        quote_plus(secret, safe="").encode("ascii"),
    }
    percent_encoded = {
        re.sub(
            r"%[0-9A-F]{2}",
            lambda match: match.group(0).lower(),
            value,
        )
        for value in (
            quote(secret, safe=""),
            quote_plus(secret, safe=""),
        )
    }
    forms.update(form.encode("ascii") for form in percent_encoded)
    return tuple(form for form in forms if form)


@dataclass(frozen=True)
class SecretPatternSet:
    patterns: tuple[bytes, ...]
    carry_size: int

    @classmethod
    def from_secrets(cls, secrets: tuple[str, ...]) -> "SecretPatternSet":
        patterns = tuple(
            sorted(
                {
                    pattern
                    for secret in secrets
                    for pattern in encoded_secret_forms(secret)
                },
                key=len,
                reverse=True,
            )
        )
        carry_size = (
            max(len(pattern) for pattern in patterns) - 1
            if patterns
            else 0
        )
        return cls(
            patterns=patterns,
            carry_size=carry_size,
        )

    def __repr__(self) -> str:
        return "SecretPatternSet(patterns=<redacted>)"


class StreamingLeakFilter:
    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._patterns = SecretPatternSet.from_secrets(secrets)
        self._buffer = b""
        self._detected = False

    @property
    def detected(self) -> bool:
        return self._detected

    def _first_match(self, data: bytes) -> int | None:
        matches = [
            index
            for pattern in self._patterns.patterns
            if (index := data.find(pattern)) >= 0
        ]
        return min(matches) if matches else None

    def _protected_suffix_length(self, data: bytes) -> int:
        maximum = min(len(data), self._patterns.carry_size)
        for length in range(maximum, 0, -1):
            suffix = data[-length:]
            if any(
                pattern.startswith(suffix)
                for pattern in self._patterns.patterns
            ):
                return length
        return 0

    def feed(self, data: bytes) -> bytes:
        if self._detected or not data:
            return b""
        self._buffer += data
        match_index = self._first_match(self._buffer)
        if match_index is not None:
            self._detected = True
            safe = self._buffer[:match_index]
            self._buffer = b""
            return safe

        carry_length = self._protected_suffix_length(self._buffer)
        safe_length = len(self._buffer) - carry_length
        safe = self._buffer[:safe_length]
        self._buffer = self._buffer[safe_length:]
        return safe

    def finish(self) -> bytes:
        if self._detected:
            self._buffer = b""
            return b""
        match_index = self._first_match(self._buffer)
        if match_index is not None:
            self._detected = True
            safe = self._buffer[:match_index]
            self._buffer = b""
            return safe
        safe = self._buffer
        self._buffer = b""
        return safe

    def __repr__(self) -> str:
        return (
            "StreamingLeakFilter("
            f"detected={self._detected}, patterns=<redacted>)"
        )
