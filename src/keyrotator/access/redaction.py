from __future__ import annotations

import base64
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class LeakMatch:
    start: int
    end: int


@dataclass(frozen=True)
class ReleasedSegment:
    stream: str
    data: bytes


@dataclass
class _PendingSegment:
    stream: str
    data: bytes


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
    }
    return tuple(form for form in forms if form)


def _percent_escape_pattern(byte: int) -> bytes:
    encoded = f"{byte:02X}"
    characters: list[str] = []
    for character in encoded:
        if character.isdigit():
            characters.append(character)
        else:
            characters.append(f"[{character}{character.lower()}]")
    return f"%{''.join(characters)}".encode("ascii")


def _byte_pattern(byte: int) -> bytes:
    literal = re.escape(bytes([byte]))
    alternatives = [literal, _percent_escape_pattern(byte)]
    if byte == ord(" "):
        alternatives.append(re.escape(b"+"))
    return b"(?:" + b"|".join(alternatives) + b")"


def canonical_percent_pattern(raw: bytes) -> re.Pattern[bytes]:
    expression = b"".join(_byte_pattern(byte) for byte in raw)
    return re.compile(expression, re.DOTALL)


@dataclass(frozen=True)
class SecretPatternSet:
    patterns: tuple[bytes, ...]
    canonical_patterns: tuple[re.Pattern[bytes], ...]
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
        canonical_patterns = tuple(
            canonical_percent_pattern(secret.encode("utf-8"))
            for secret in secrets
            if secret
        )
        maximum_length = max(
            [
                *(len(pattern) for pattern in patterns),
                *(len(secret.encode("utf-8")) * 3 for secret in secrets),
            ],
            default=0,
        )
        return cls(
            patterns=patterns,
            canonical_patterns=canonical_patterns,
            carry_size=max(0, maximum_length - 1),
        )

    def first_match(self, data: bytes) -> LeakMatch | None:
        matches: list[LeakMatch] = []
        for pattern in self.patterns:
            start = data.find(pattern)
            if start >= 0:
                matches.append(LeakMatch(start, start + len(pattern)))
        for pattern in self.canonical_patterns:
            match = pattern.search(data)
            if match is not None:
                matches.append(LeakMatch(match.start(), match.end()))
        if not matches:
            return None
        return min(matches, key=lambda match: (match.start, -match.end))

    def __repr__(self) -> str:
        return "SecretPatternSet(patterns=<redacted>)"


class SharedStreamLeakFilter:
    """Scan one globally ordered pending queue for stdout and stderr.

    The queue retains at least ``max_pattern_length - 1`` combined bytes when
    enough data exists, then releases only the safe prefix back to each
    original stream. Chunks from different streams are concatenated in the
    order selector events are observed. This can reject benign bytes that
    happen to form a secret across adjacent events, but prevents a secret from
    escaping by splitting it between streams.
    """

    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._pattern_set = SecretPatternSet.from_secrets(secrets)
        self._pending: list[_PendingSegment] = []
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

    @property
    def pending(self) -> bytes:
        return b"".join(segment.data for segment in self._pending)

    def _consume_prefix(
        self,
        length: int,
    ) -> tuple[ReleasedSegment, ...]:
        if length <= 0:
            return ()
        released: list[ReleasedSegment] = []
        remaining = length
        pending: list[_PendingSegment] = []
        for segment in self._pending:
            if remaining >= len(segment.data):
                released.append(
                    ReleasedSegment(segment.stream, segment.data)
                )
                remaining -= len(segment.data)
                continue
            if remaining > 0:
                released.append(
                    ReleasedSegment(
                        segment.stream,
                        segment.data[:remaining],
                    )
                )
                pending.append(
                    _PendingSegment(
                        segment.stream,
                        segment.data[remaining:],
                    )
                )
                remaining = 0
                continue
            pending.append(segment)
        self._pending = [segment for segment in pending if segment.data]
        return tuple(released)

    def _origins_for_range(self, start: int, end: int) -> set[str]:
        origins: set[str] = set()
        offset = 0
        for segment in self._pending:
            segment_end = offset + len(segment.data)
            if start < segment_end and end > offset:
                origins.add(segment.stream)
            offset = segment_end
        return origins

    def _check_match(self) -> tuple[ReleasedSegment, ...] | None:
        combined = self.pending
        match = self._pattern_set.first_match(combined)
        if match is None:
            return None
        origins = self._origins_for_range(match.start, match.end)
        released = self._consume_prefix(match.start)
        self._cross_stream = len(origins) > 1
        self._detected = True
        self._pending.clear()
        return released

    def feed(
        self,
        stream: str,
        data: bytes,
    ) -> tuple[ReleasedSegment, ...]:
        if self._detected or not data:
            return ()
        if self._pending and self._pending[-1].stream == stream:
            self._pending[-1].data += data
        else:
            self._pending.append(_PendingSegment(stream, data))
        detected_release = self._check_match()
        if detected_release is not None:
            return detected_release

        combined_length = sum(
            len(segment.data) for segment in self._pending
        )
        release_length = max(
            0,
            combined_length - self._pattern_set.carry_size,
        )
        return self._consume_prefix(release_length)

    def finish_all(self) -> tuple[ReleasedSegment, ...]:
        if self._detected:
            return ()
        detected_release = self._check_match()
        if detected_release is not None:
            return detected_release
        released = tuple(
            ReleasedSegment(segment.stream, segment.data)
            for segment in self._pending
        )
        self._pending.clear()
        return released

    def discard(self) -> None:
        self._pending.clear()

    def __repr__(self) -> str:
        return (
            "SharedStreamLeakFilter("
            f"detected={self._detected}, "
            f"cross_stream={self._cross_stream}, patterns=<redacted>)"
        )


class StreamingLeakFilter:
    """Single-stream compatibility wrapper over the shared global filter."""

    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._shared = SharedStreamLeakFilter(secrets)

    @property
    def detected(self) -> bool:
        return self._shared.detected

    @property
    def pending(self) -> bytes:
        return self._shared.pending

    def feed(self, data: bytes) -> bytes:
        return b"".join(
            segment.data
            for segment in self._shared.feed("stdout", data)
        )

    def finish(self) -> bytes:
        return b"".join(
            segment.data
            for segment in self._shared.finish_all()
        )

    def discard(self) -> None:
        self._shared.discard()

    def __repr__(self) -> str:
        return (
            "StreamingLeakFilter("
            f"detected={self.detected}, patterns=<redacted>)"
        )
