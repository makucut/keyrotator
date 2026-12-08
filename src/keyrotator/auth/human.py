from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path
from dataclasses import dataclass
from typing import Protocol

from keyrotator.errors import KeyrotatorError


class HumanAuthUnsupportedError(KeyrotatorError):
    code = "HUMAN_AUTH_UNSUPPORTED"


@dataclass(frozen=True)
class HumanAuthenticationResult:
    authenticated: bool
    reason_code: str


class HumanAuthenticator(Protocol):
    def authenticate(self, reason: str) -> HumanAuthenticationResult:
        """Authenticate the local human without exposing credentials to callers."""


_SWIFT_LOCAL_AUTHENTICATION = r"""
import Foundation
import LocalAuthentication

let context = LAContext()
context.localizedCancelTitle = "Cancel"
var availabilityError: NSError?
let policy = LAPolicy.deviceOwnerAuthentication
if !context.canEvaluatePolicy(policy, error: &availabilityError) {
    exit(3)
}

var finished = false
var outcome: Int32 = 2
context.evaluatePolicy(
    policy,
    localizedReason: CommandLine.arguments.dropFirst().joined(separator: " ")
) { success, error in
    if success {
        outcome = 0
    } else {
        let evaluationError = error as NSError?
        let code = evaluationError?.code ?? -1
        if evaluationError?.domain == LAError.errorDomain &&
            (code == LAError.userCancel.rawValue ||
             code == LAError.appCancel.rawValue ||
             code == LAError.systemCancel.rawValue) {
            outcome = 1
        }
    }
    finished = true
}

while !finished {
    RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05))
}
exit(outcome)
"""


class MacLocalAuthenticationAuthenticator:
    """Use macOS LocalAuthentication with Touch ID or the local password."""

    def __init__(
        self,
        *,
        swift_executable: str | None = None,
        timeout_seconds: float = 120.0,
    ) -> None:
        self.swift_executable = swift_executable
        self.timeout_seconds = timeout_seconds

    def availability(self) -> tuple[bool, str | None]:
        if platform.system() != "Darwin":
            return False, "HUMAN_AUTH_UNSUPPORTED"
        executable = Path(self.swift_executable or "/usr/bin/swift")
        if not executable.is_file():
            return False, "HUMAN_AUTH_BACKEND_UNAVAILABLE"
        return True, None

    def authenticate(self, reason: str) -> HumanAuthenticationResult:
        available, reason_code = self.availability()
        if not available:
            if reason_code == "HUMAN_AUTH_UNSUPPORTED":
                raise HumanAuthUnsupportedError(
                    "human authentication is supported only on macOS"
                )
            return HumanAuthenticationResult(False, str(reason_code))

        executable = str(Path(self.swift_executable or "/usr/bin/swift"))
        environment = {
            name: os.environ[name]
            for name in ("HOME", "TMPDIR", "LANG", "LC_ALL")
            if name in os.environ
        }
        environment["PATH"] = "/usr/bin:/bin"
        try:
            result = subprocess.run(
                [executable, "-e", _SWIFT_LOCAL_AUTHENTICATION, reason],
                check=False,
                capture_output=True,
                env=environment,
                text=True,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return HumanAuthenticationResult(False, "HUMAN_AUTH_TIMEOUT")
        except OSError:
            return HumanAuthenticationResult(
                False,
                "HUMAN_AUTH_BACKEND_UNAVAILABLE",
            )

        if result.returncode == 0:
            return HumanAuthenticationResult(True, "HUMAN_AUTH_SUCCEEDED")
        if result.returncode == 1:
            return HumanAuthenticationResult(False, "HUMAN_AUTH_CANCELLED")
        if result.returncode == 3:
            return HumanAuthenticationResult(
                False,
                "HUMAN_AUTH_UNAVAILABLE",
            )
        return HumanAuthenticationResult(False, "HUMAN_AUTH_FAILED")
