from __future__ import annotations

import os
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from typing import Any, Protocol, cast

from .redaction import SharedStreamLeakFilter


POST_EXIT_DRAIN_SECONDS = 0.5
PROCESS_GROUP_TERM_GRACE_SECONDS = 0.2


class ExecutionResult(int):
    def __new__(
        cls,
        exit_code: int,
        *,
        leak_detected: bool = False,
        cross_stream: bool = False,
        suppressed_streams: tuple[str, ...] = (),
    ) -> "ExecutionResult":
        result = super().__new__(cls, exit_code)
        cast(Any, result)._leak_detected = leak_detected
        cast(Any, result)._cross_stream = cross_stream
        cast(Any, result)._suppressed_streams = suppressed_streams
        return result

    @property
    def exit_code(self) -> int:
        return int(self)

    @property
    def leak_detected(self) -> bool:
        return bool(getattr(self, "_leak_detected", False))

    @property
    def cross_stream(self) -> bool:
        return bool(getattr(self, "_cross_stream", False))

    @property
    def suppressed_streams(self) -> tuple[str, ...]:
        return cast(
            tuple[str, ...],
            getattr(self, "_suppressed_streams", ()),
        )


class BinaryOutput(Protocol):
    def write(self, data: bytes, /) -> int:
        """Write bytes to a caller-facing output stream."""
        ...

    def flush(self) -> None:
        """Flush previously written bytes."""
        ...


class CommandExecutor(Protocol):
    def run(
        self,
        command: Sequence[str],
        *,
        environment: Mapping[str, str],
        secrets: tuple[str, ...],
        stdin: int | None = None,
    ) -> ExecutionResult | int:
        """Run a child command without exposing secrets in argv."""
        ...


class StreamingExecutor:
    def __init__(
        self,
        *,
        stdout: BinaryOutput,
        stderr: BinaryOutput,
        select_timeout: float = 0.1,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.select_timeout = select_timeout

    @staticmethod
    def _write(stream: BinaryOutput, data: bytes) -> None:
        if not data:
            return
        try:
            stream.write(data)
            stream.flush()
        except (BrokenPipeError, OSError):
            return

    @staticmethod
    def _exit_code(returncode: int) -> int:
        if returncode < 0:
            return 128 + abs(returncode)
        return returncode

    def _install_signal_forwarders(
        self,
        process: subprocess.Popen[bytes],
    ) -> dict[signal.Signals, Any]:
        if threading.current_thread() is not threading.main_thread():
            return {}
        previous: dict[signal.Signals, Any] = {}
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.getsignal(signum)

            def forward(
                received: int,
                _frame: object,
                *,
                child_pid: int = process.pid,
            ) -> None:
                try:
                    os.killpg(child_pid, received)
                except ProcessLookupError:
                    pass

            signal.signal(signum, forward)
        return previous

    @staticmethod
    def _restore_signal_forwarders(
        previous: Mapping[signal.Signals, Any],
    ) -> None:
        for signum, handler in previous.items():
            signal.signal(signum, handler)

    def run(
        self,
        command: Sequence[str],
        *,
        environment: Mapping[str, str],
        secrets: tuple[str, ...],
        stdin: int | None = None,
    ) -> ExecutionResult:
        process = subprocess.Popen(
            list(command),
            env=dict(environment),
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
        )
        assert process.stdout is not None
        assert process.stderr is not None

        streams = {
            "stdout": (process.stdout, self.stdout),
            "stderr": (process.stderr, self.stderr),
        }
        descriptor_names = {
            file_object.fileno(): name
            for name, (file_object, _writer) in streams.items()
        }
        leak_filter = SharedStreamLeakFilter(secrets)
        previous_handlers = self._install_signal_forwarders(process)
        selector = selectors.DefaultSelector()
        forced_close = False
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            main_exit_deadline: float | None = None
            while selector.get_map():
                if process.poll() is not None and main_exit_deadline is None:
                    main_exit_deadline = (
                        time.monotonic() + POST_EXIT_DRAIN_SECONDS
                    )
                timeout = self.select_timeout
                if main_exit_deadline is not None:
                    remaining = main_exit_deadline - time.monotonic()
                    if remaining <= 0:
                        forced_close = True
                        break
                    timeout = min(timeout, remaining)

                for key, _events in selector.select(timeout):
                    descriptor = key.fd
                    stream_name = descriptor_names[descriptor]
                    try:
                        data = os.read(descriptor, 65536)
                    except OSError:
                        data = b""
                    if data:
                        for segment in leak_filter.feed(
                            stream_name,
                            data,
                        ):
                            segment_writer = streams[segment.stream][1]
                            self._write(segment_writer, segment.data)
                        continue
                    selector.unregister(descriptor)

            exit_code = self._exit_code(process.wait())
            for segment in leak_filter.finish_all():
                segment_writer = streams[segment.stream][1]
                self._write(segment_writer, segment.data)
        finally:
            selector.close()
            process.stdout.close()
            process.stderr.close()
            self._cleanup_process_group(process)
            self._restore_signal_forwarders(previous_handlers)

        leak_detected = leak_filter.detected
        if leak_detected:
            self._write(
                self.stderr,
                b"output suppressed: key material detected\n",
            )
            exit_code = 126
        elif forced_close:
            self._write(
                self.stderr,
                b"child process group closed after main process exit\n",
            )
        return ExecutionResult(
            exit_code,
            leak_detected=leak_detected,
            cross_stream=leak_filter.cross_stream,
            suppressed_streams=(
                leak_filter.suppressed_streams if leak_detected else ()
            ),
        )

    @staticmethod
    def _process_group_exists(process_group_id: int) -> bool:
        try:
            os.killpg(process_group_id, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def _cleanup_process_group(
        self,
        process: subprocess.Popen[bytes],
    ) -> None:
        process_group_id = process.pid
        if self._process_group_exists(process_group_id):
            try:
                os.killpg(process_group_id, signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = (
                time.monotonic() + PROCESS_GROUP_TERM_GRACE_SECONDS
            )
            while (
                self._process_group_exists(process_group_id)
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            if self._process_group_exists(process_group_id):
                try:
                    os.killpg(process_group_id, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if process.poll() is None:
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
