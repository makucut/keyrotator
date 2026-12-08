from __future__ import annotations

import base64
import io
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

from keyrotator.access.redaction import (
    SharedStreamLeakFilter,
    StreamingLeakFilter,
    encoded_secret_forms,
)
from keyrotator.access.streaming import StreamingExecutor


class IncrementalWriter:
    def __init__(self) -> None:
        self.data = bytearray()
        self.written = threading.Event()
        self._lock = threading.Lock()

    def write(self, data: bytes) -> int:
        with self._lock:
            self.data.extend(data)
            self.written.set()
        return len(data)

    def flush(self) -> None:
        return


class StreamingExecTests(unittest.TestCase):
    def test_cross_chunk_exact_base64_and_hex_detection(
        self,
    ) -> None:
        secret = "sk-cross-跨_/?+"
        raw = secret.encode("utf-8")
        encoded = encoded_secret_forms(secret)
        wanted = (
            raw,
            base64.b64encode(raw),
            raw.hex().encode("ascii"),
        )
        for pattern in wanted:
            with self.subTest(pattern_type=pattern[:8]):
                self.assertIn(pattern, encoded)
                leak_filter = StreamingLeakFilter((secret,))
                emitted = bytearray()
                emitted.extend(leak_filter.feed(b"safe:"))
                split = max(1, len(pattern) // 2)
                emitted.extend(leak_filter.feed(pattern[:split]))
                emitted.extend(leak_filter.feed(pattern[split:]))
                emitted.extend(leak_filter.finish())
                self.assertTrue(leak_filter.detected)
                self.assertNotIn(pattern, emitted)
                self.assertNotIn(secret, emitted.decode("utf-8", "ignore"))

    def test_canonical_percent_matcher_accepts_mixed_partial_encoding(
        self,
    ) -> None:
        cases = (
            (
                "Synthetic",
                "".join(
                    f"%{byte:02X}" if index % 2 else f"%{byte:02x}"
                    for index, byte in enumerate(b"Synthetic")
                ).encode("ascii"),
            ),
            ("sk-API-value", b"sk-%41PI-value"),
            ("跨", b"%e8%B7%a8"),
            ("space value", b"space+value"),
            ("space value", b"space%20value"),
        )
        for secret, encoded in cases:
            with self.subTest(secret=secret, encoded=encoded):
                leak_filter = StreamingLeakFilter((secret,))
                split = max(1, len(encoded) // 2)
                emitted = leak_filter.feed(encoded[:split])
                emitted += leak_filter.feed(encoded[split:-1])
                emitted += leak_filter.feed(encoded[-1:])
                emitted += leak_filter.finish()
                self.assertTrue(leak_filter.detected)
                self.assertNotIn(encoded, emitted)

    def test_incremental_safe_output_is_visible_before_child_exit(self) -> None:
        writer = IncrementalWriter()
        executor = StreamingExecutor(
            stdout=writer,
            stderr=io.BytesIO(),
        )
        outcome: list[int] = []
        safe_prefix = b"first" * 64 + b"\n"

        def run() -> None:
            outcome.append(
                executor.run(
                    (
                        sys.executable,
                        "-c",
                        (
                            "import sys,time;"
                            f"sys.stdout.buffer.write({safe_prefix!r});"
                            "sys.stdout.buffer.flush();"
                            "time.sleep(1.2);"
                            "sys.stdout.buffer.write(b'second\\n');"
                            "sys.stdout.buffer.flush()"
                        ),
                    ),
                    environment={"PATH": os.environ.get("PATH", "")},
                    secrets=("synthetic-unemitted-secret",),
                )
            )

        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(writer.written.wait(0.8))
        self.assertTrue(thread.is_alive())
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(outcome, [0])
        self.assertIn(safe_prefix, writer.data)
        self.assertIn(b"second\n", writer.data)

    def test_leak_suppression_returns_126_and_never_emits_secret(self) -> None:
        secret = "synthetic-stream-secret-ABC123"
        stdout = io.BytesIO()
        stderr = io.BytesIO()
        executor = StreamingExecutor(stdout=stdout, stderr=stderr)
        encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        child = (
            "import sys,time;"
            "sys.stdout.write('safe-before\\n');"
            "sys.stdout.flush();"
            f"sys.stdout.write({encoded[:8]!r});"
            "sys.stdout.flush();"
            "time.sleep(0.05);"
            f"sys.stdout.write({encoded[8:]!r});"
            "sys.stdout.flush()"
        )

        exit_code = executor.run(
            (sys.executable, "-c", child),
            environment={"PATH": os.environ.get("PATH", "")},
            secrets=(secret,),
        )

        self.assertEqual(exit_code, 126)
        self.assertNotIn(encoded.encode("ascii"), stdout.getvalue())
        self.assertNotIn(secret.encode("utf-8"), stdout.getvalue())
        self.assertIn(b"safe-before", stdout.getvalue())
        self.assertIn(b"output suppressed", stderr.getvalue())
        self.assertTrue(exit_code.leak_detected)
        self.assertEqual(
            exit_code.suppressed_streams,
            ("stdout", "stderr"),
        )

    def test_secret_split_across_stdout_and_stderr_is_suppressed(self) -> None:
        secret = "synthetic-cross-stream-secret"
        raw = secret.encode("utf-8")
        mixed_percent = "".join(
            f"%{byte:02X}" if index % 2 else f"%{byte:02x}"
            for index, byte in enumerate(raw)
        ).encode("ascii")
        forms = (
            ("exact", raw),
            ("base64", base64.b64encode(raw)),
            ("mixed-percent", mixed_percent),
        )
        for first_stream, second_stream in (
            ("stdout", "stderr"),
            ("stderr", "stdout"),
        ):
            for form_name, pattern in forms:
                midpoint = len(pattern) // 2
                halves = (pattern[:midpoint], pattern[midpoint:])
                trailing = b"\nTAIL"
                with self.subTest(
                    first_stream=first_stream,
                    second_stream=second_stream,
                    form=form_name,
                ):
                    stdout = io.BytesIO()
                    stderr = io.BytesIO()
                    executor = StreamingExecutor(
                        stdout=stdout,
                        stderr=stderr,
                    )
                    child = (
                        "import sys,time;"
                        f"sys.{first_stream}.buffer.write({halves[0]!r});"
                        f"sys.{first_stream}.buffer.flush();"
                        "time.sleep(0.05);"
                        f"sys.{second_stream}.buffer.write("
                        f"{halves[1] + trailing!r});"
                        f"sys.{second_stream}.buffer.flush()"
                    )

                    result = executor.run(
                        (sys.executable, "-c", child),
                        environment={"PATH": os.environ.get("PATH", "")},
                        secrets=(secret,),
                    )

                    self.assertEqual(result, 126)
                    self.assertTrue(result.leak_detected)
                    self.assertTrue(result.cross_stream)
                    self.assertEqual(
                        result.suppressed_streams,
                        ("stdout", "stderr"),
                    )
                    output = stdout.getvalue() + stderr.getvalue()
                    self.assertNotIn(halves[0], output)
                    self.assertNotIn(halves[1], output)
                    self.assertNotIn(raw, output)
                    self.assertNotIn(pattern, output)

    def test_cross_stream_tails_release_safe_prefix_to_original_streams(
        self,
    ) -> None:
        secret = "shared-queue-secret"
        midpoint = len(secret) // 2
        leak_filter = SharedStreamLeakFilter((secret,))
        stdout_release = leak_filter.feed(
            "stdout",
            b"O" * 256 + secret[:midpoint].encode("utf-8"),
        )
        self.assertTrue(stdout_release)
        self.assertTrue(
            all(segment.stream == "stdout" for segment in stdout_release)
        )
        self.assertIn(b"O", b"".join(segment.data for segment in stdout_release))

        leak_filter.feed(
            "stderr",
            secret[midpoint:].encode("utf-8") + b"\nTRAIL",
        )

        self.assertTrue(leak_filter.detected)
        self.assertTrue(leak_filter.cross_stream)
        self.assertEqual(
            leak_filter.suppressed_streams,
            ("stdout", "stderr"),
        )

    def test_cross_stream_tails_remain_bounded(self) -> None:
        secret = "bounded-cross-stream-secret"
        leak_filter = SharedStreamLeakFilter((secret,))
        leak_filter.feed("stdout", b"O" * 10000)
        self.assertLessEqual(len(leak_filter.pending), leak_filter.carry_size)
        leak_filter.feed("stderr", b"E" * 10000)
        self.assertLessEqual(
            len(leak_filter.pending),
            leak_filter.carry_size * 2,
        )

    def test_background_descendant_cannot_hold_pipes_open(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        heartbeat = root / "heartbeat"
        group_file = root / "group"
        child = textwrap.dedent(
            f"""
            import os
            import pathlib
            import subprocess
            import sys
            import time

            pathlib.Path({str(group_file)!r}).write_text(
                str(os.getpgid(0)),
                encoding="ascii",
            )
            subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import pathlib,time\\n"
                    "path=pathlib.Path({str(heartbeat)!r})\\n"
                    "while True:\\n"
                    "    with path.open('ab') as handle:\\n"
                    "        handle.write(b'x')\\n"
                    "        handle.flush()\\n"
                    "    time.sleep(0.05)\\n",
                ]
            )
            while not pathlib.Path({str(heartbeat)!r}).exists():
                time.sleep(0.01)
            print("main-done", flush=True)
            """
        )
        stdout = io.BytesIO()
        stderr = io.BytesIO()
        executor = StreamingExecutor(stdout=stdout, stderr=stderr)
        outcome = []

        def run() -> None:
            started = time.monotonic()
            result = executor.run(
                (sys.executable, "-c", child),
                environment={"PATH": os.environ.get("PATH", "")},
                secrets=(),
            )
            outcome.append((result, time.monotonic() - started))

        thread = threading.Thread(target=run)
        thread.start()
        thread.join(2)
        if thread.is_alive():
            if group_file.exists():
                os.killpg(
                    int(group_file.read_text(encoding="ascii")),
                    signal.SIGTERM,
                )
            thread.join(5)
            self.fail("executor hung while a background descendant held pipes")

        result, elapsed = outcome[0]
        self.assertEqual(result, 0)
        self.assertLess(elapsed, 2)
        self.assertIn(b"main-done", stdout.getvalue())
        self.assertIn(b"process group closed", stderr.getvalue())
        time.sleep(0.05)
        first_size = heartbeat.stat().st_size
        time.sleep(0.2)
        self.assertEqual(heartbeat.stat().st_size, first_size)

    def test_sigint_sigterm_and_sighup_forward_to_child_group(self) -> None:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=signum.name):
                self._assert_signal_forwarded(signum)

    def _assert_signal_forwarded(self, signum: signal.Signals) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        ready = root / "ready"
        received = root / "received"
        helper = root / "signal_helper.py"
        child_code = textwrap.dedent(
            f"""
            import pathlib
            import signal
            import time

            def stop(signum, _frame):
                pathlib.Path({str(received)!r}).write_text(
                    signal.Signals(signum).name,
                    encoding="ascii",
                )
                raise SystemExit(23)

            for handled in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(handled, stop)
            pathlib.Path({str(ready)!r}).write_text("ready", encoding="ascii")
            signal.pause()
            """
        )
        helper.write_text(
            textwrap.dedent(
                f"""
                import sys
                from keyrotator.access.streaming import StreamingExecutor

                exit_code = StreamingExecutor(
                    stdout=sys.stdout.buffer,
                    stderr=sys.stderr.buffer,
                ).run(
                    (sys.executable, "-c", {child_code!r}),
                    environment={{"PATH": {os.environ.get("PATH", "")!r}}},
                    secrets=(),
                )
                raise SystemExit(exit_code)
                """
            ),
            encoding="utf-8",
        )
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(
            Path(__file__).resolve().parents[1] / "src"
        )
        process = subprocess.Popen(
            [sys.executable, str(helper)],
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                if process.poll() is not None:
                    break
                time.sleep(0.02)
            if not ready.exists():
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)
                assert process.stderr is not None
                stderr_output = process.stderr.read()
                self.fail(stderr_output.decode("utf-8", "replace"))
            os.kill(process.pid, signum)
            _stdout, stderr = process.communicate(timeout=5)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
        self.assertEqual(process.returncode, 23, stderr)
        self.assertEqual(received.read_text(encoding="ascii"), signum.name)


if __name__ == "__main__":
    unittest.main()
