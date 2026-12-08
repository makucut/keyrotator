"""Stable metadata-only access resolution."""

from .inventory import (
    AVAILABILITY_NOT_STORED,
    AVAILABILITY_STORED,
    AVAILABILITY_UNKNOWN,
    inventory,
    keychain_service,
    matches_provider,
    normalize,
    provider_aliases,
    resolve_access,
    resolve_which,
)


__all__ = [
    "AVAILABILITY_NOT_STORED",
    "AVAILABILITY_STORED",
    "AVAILABILITY_UNKNOWN",
    "inventory",
    "keychain_service",
    "matches_provider",
    "normalize",
    "provider_aliases",
    "resolve_access",
    "resolve_which",
]
