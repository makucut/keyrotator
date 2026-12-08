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
    def test_cross_chunk_exact_base64_hex_and_urlencoded_detection(
        self,
    ) -> None:
        secret = "sk-cross-chunk_/?+"
        encoded = encoded_secret_forms(secret)
        wanted = (
            secret.encode("utf-8"),
            base64.b64encode(secret.encode("utf-8")),
            secret.encode("utf-8").hex().encode("ascii"),
            "sk-cross-chunk_%2F%3F%2B".encode("ascii"),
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

    def test_incremental_safe_output_is_visible_before_child_exit(self) -> None:
        writer = IncrementalWriter()
        executor = StreamingExecutor(
            stdout=writer,
            stderr=io.BytesIO(),
        )
        outcome: list[int] = []

        def run() -> None:
            outcome.append(
                executor.run(
                    (
                        sys.executable,
                        "-c",
                        (
                            "import sys,time;"
                            "sys.stdout.buffer.write(b'first\\n');"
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
        self.assertIn(b"first\n", writer.data)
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
