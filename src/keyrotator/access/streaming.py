from __future__ import annotations

import os
import selectors
import signal
import subprocess
import threading
from collections.abc import Mapping, Sequence
from typing import Any, BinaryIO, Protocol

from .redaction import StreamingLeakFilter


class CommandExecutor(Protocol):
    def run(
        self,
        command: Sequence[str],
        *,
        environment: Mapping[str, str],
        secrets: tuple[str, ...],
        stdin: int | None = None,
    ) -> int:
        """Run a child command without exposing secrets in argv."""
        ...


class StreamingExecutor:
    def __init__(
        self,
        *,
        stdout: BinaryIO,
        stderr: BinaryIO,
        select_timeout: float = 0.1,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.select_timeout = select_timeout

    @staticmethod
    def _write(stream: BinaryIO, data: bytes) -> None:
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
    ) -> int:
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

        filters = {
            process.stdout.fileno(): StreamingLeakFilter(secrets),
            process.stderr.fileno(): StreamingLeakFilter(secrets),
        }
        output = {
            process.stdout.fileno(): self.stdout,
            process.stderr.fileno(): self.stderr,
        }
        previous_handlers = self._install_signal_forwarders(process)
        selector = selectors.DefaultSelector()
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            while selector.get_map():
                for key, _events in selector.select(self.select_timeout):
                    file_object = key.fileobj
                    descriptor = key.fd
                    try:
                        data = os.read(descriptor, 65536)
                    except OSError:
                        data = b""
                    if data:
                        safe = filters[descriptor].feed(data)
                        self._write(output[descriptor], safe)
                        continue
                    tail = filters[descriptor].finish()
                    self._write(output[descriptor], tail)
                    selector.unregister(descriptor)
            exit_code = self._exit_code(process.wait())
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
            selector.close()
            process.stdout.close()
            process.stderr.close()
            self._restore_signal_forwarders(previous_handlers)

        if any(leak_filter.detected for leak_filter in filters.values()):
            self._write(
                self.stderr,
                b"output suppressed: key material detected\n",
            )
            return 126
        return exit_code
