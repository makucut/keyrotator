"""Rotation orchestration boundary.

Provider adapters own Provider-side lifecycle calls only. KR-110 will add the
rotation service that owns local Keychain, SQLite, dotenv, registry, and audit
effects, including rollback bookkeeping and propagation. KR-100 intentionally
defines the contract without implementing rotation behavior.
"""
