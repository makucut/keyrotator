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
    fully_percent_encoded = {
        "".join(f"%{byte:02X}" for byte in raw),
        "".join(f"%{byte:02x}" for byte in raw),
    }
    forms.update(form.encode("ascii") for form in fully_percent_encoded)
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

    @property
    def pending(self) -> bytes:
        return self._buffer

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
                pattern.startswith(suffix) or pattern.endswith(suffix)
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

    def discard(self) -> None:
        self._buffer = b""

    def __repr__(self) -> str:
        return (
            "StreamingLeakFilter("
            f"detected={self._detected}, patterns=<redacted>)"
        )


class SharedStreamLeakFilter:
    """Coordinate leak detection across stdout and stderr.

    Pending suffixes are compared as both stdout+stderr and stderr+stdout.
    Any match conservatively suppresses both streams. This can reject benign
    byte sequences split across streams, but does not let reordered halves
    reconstruct the secret.
    """

    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._patterns = SecretPatternSet.from_secrets(secrets)
        self._filters = {
            "stdout": StreamingLeakFilter(secrets),
            "stderr": StreamingLeakFilter(secrets),
        }
        self._detected = False
        self._cross_stream = False

    @property
    def detected(self) -> bool:
        return self._detected

    @property
    def cross_stream(self) -> bool:
        return self._cross_stream

    @property
    def suppressed_streams(self) -> tuple[str, ...]:
        if not self._detected:
            return ()
        return ("stdout", "stderr")

    def _detect_cross_stream(self) -> bool:
        stdout_pending = self._filters["stdout"].pending
        stderr_pending = self._filters["stderr"].pending
        if not stdout_pending or not stderr_pending:
            return False
        combined = (
            stdout_pending + stderr_pending,
            stderr_pending + stdout_pending,
        )
        if any(
            pattern in candidate
            for pattern in self._patterns.patterns
            for candidate in combined
        ):
            self._detected = True
            self._cross_stream = True
            return True
        return False

    def _suppress_all(self) -> None:
        for leak_filter in self._filters.values():
            leak_filter.discard()

    def feed(self, stream: str, data: bytes) -> bytes:
        if self._detected or not data:
            return b""
        leak_filter = self._filters[stream]
        safe = leak_filter.feed(data)
        if leak_filter.detected:
            self._detected = True
        if not self._detected:
            self._detect_cross_stream()
        if self._detected:
            self._suppress_all()
        return safe

    def finish_all(self) -> dict[str, bytes]:
        if self._detected:
            return {}
        if self._detect_cross_stream():
            self._suppress_all()
            return {}
        tails: dict[str, bytes] = {}
        for name, leak_filter in self._filters.items():
            tails[name] = leak_filter.finish()
            if leak_filter.detected:
                self._detected = True
                self._suppress_all()
                return {}
        return tails

    def __repr__(self) -> str:
        return (
            "SharedStreamLeakFilter("
            f"detected={self._detected}, "
            f"cross_stream={self._cross_stream}, patterns=<redacted>)"
        )
