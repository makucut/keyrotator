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
    """Maintain one bounded tail per stream and scan both join orientations.

    Each stream retains its most recent ``max_pattern_length - 1`` bytes.
    Before releasing any overflow, the filter checks each stream independently
    and checks both ``stdout_tail + stderr_tail`` and
    ``stderr_tail + stdout_tail``. This intentionally trades false positives
    from unrelated cross-stream bytes for deterministic reverse-order
    protection without depending on selector event order.
    """

    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._pattern_set = SecretPatternSet.from_secrets(secrets)
        self._tails = {
            "stdout": b"",
            "stderr": b"",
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

    @property
    def carry_size(self) -> int:
        return self._pattern_set.carry_size

    @property
    def pending(self) -> bytes:
        return self._tails["stdout"] + self._tails["stderr"]

    def _check_match(self) -> tuple[ReleasedSegment, ...] | None:
        stdout_tail = self._tails["stdout"]
        stderr_tail = self._tails["stderr"]
        stdout_match = self._pattern_set.first_match(stdout_tail)
        stderr_match = self._pattern_set.first_match(stderr_tail)
        forward_cross_match = (
            self._pattern_set.first_match(
                stdout_tail + stderr_tail
            )
            if stdout_tail and stderr_tail
            else None
        )
        reverse_cross_match = (
            self._pattern_set.first_match(
                stderr_tail + stdout_tail
            )
            if stdout_tail and stderr_tail
            else None
        )
        if not any(
            (
                stdout_match,
                stderr_match,
                forward_cross_match,
                reverse_cross_match,
            )
        ):
            return None
        released: list[ReleasedSegment] = []
        stdout_safe = 0
        stderr_safe = 0
        if forward_cross_match is not None or reverse_cross_match is not None:
            if (
                forward_cross_match is not None
                and reverse_cross_match is None
                and forward_cross_match.start < len(stdout_tail)
            ):
                stdout_safe = forward_cross_match.start
            if (
                reverse_cross_match is not None
                and forward_cross_match is None
                and reverse_cross_match.start < len(stderr_tail)
            ):
                stderr_safe = reverse_cross_match.start
        else:
            if stdout_match is not None:
                stdout_safe = stdout_match.start
            if stderr_match is not None:
                stderr_safe = stderr_match.start

        if stdout_safe > 0:
            released.append(
                ReleasedSegment(
                    "stdout",
                    stdout_tail[:stdout_safe],
                )
            )
        if stderr_safe > 0:
            released.append(
                ReleasedSegment(
                    "stderr",
                    stderr_tail[:stderr_safe],
                )
            )
        self._detected = True
        self._cross_stream = (
            forward_cross_match is not None
            or reverse_cross_match is not None
        )
        self._tails["stdout"] = b""
        self._tails["stderr"] = b""
        return tuple(released)

    def _release_overflow(
        self,
        stream: str,
    ) -> tuple[ReleasedSegment, ...]:
        tail = self._tails[stream]
        release_length = max(
            0,
            len(tail) - self._pattern_set.carry_size,
        )
        if release_length <= 0:
            return ()
        released = ReleasedSegment(stream, tail[:release_length])
        self._tails[stream] = tail[release_length:]
        return (released,)

    def feed(
        self,
        stream: str,
        data: bytes,
    ) -> tuple[ReleasedSegment, ...]:
        if self._detected or not data:
            return ()
        self._tails[stream] += data
        detected_release = self._check_match()
        if detected_release is not None:
            return detected_release
        released: list[ReleasedSegment] = []
        released.extend(self._release_overflow("stdout"))
        released.extend(self._release_overflow("stderr"))
        return tuple(released)

    def finish_all(self) -> tuple[ReleasedSegment, ...]:
        if self._detected:
            return ()
        detected_release = self._check_match()
        if detected_release is not None:
            return detected_release
        released = tuple(
            ReleasedSegment(stream, tail)
            for stream, tail in self._tails.items()
            if tail
        )
        self._tails["stdout"] = b""
        self._tails["stderr"] = b""
        return released

    def discard(self) -> None:
        self._tails["stdout"] = b""
        self._tails["stderr"] = b""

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
