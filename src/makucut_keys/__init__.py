"""Compatibility shim for the retired keyrotator Makucut deployment package.

This package intentionally contains no secret access, rotation, sync, or
deployment logic. It only diagnoses the legacy command surface and reads
non-secret legacy registry metadata when explicitly requested.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.2.0+migration-shim.1"
