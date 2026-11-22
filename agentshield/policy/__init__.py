"""Policy engine (M3): declarative tool/argument control in YAML.

Public API:
    Policy, DEFAULT_POLICY   -- loaded policy (immutable)
    PolicyError              -- raised on any invalid policy file
    load_policy(path)        -- strict loader/validator
"""

from .policy import (
    DEFAULT_POLICY,
    ArgRule,
    Policy,
    PolicyError,
    load_policy,
)

__all__ = [
    "ArgRule",
    "DEFAULT_POLICY",
    "Policy",
    "PolicyError",
    "load_policy",
]
