"""Secret redaction (M3) — the REDACT verdict gets real teeth.

Scope per docs/ROADMAP.md cuts: AWS access keys, GitHub tokens, JWTs
(+ Bearer headers). Finding a secret is NOT an attack verdict — legit
tools sometimes echo tokens. Secrets are MASKED in enforce mode and
merely reported in monitor mode; attack rules (detection/) still decide
ALLOW/REDACT/BLOCK exactly as in M2.
"""

from .patterns import (
    REDACT_MARKER,
    REDACTION_PATTERNS,
    RedactionPattern,
    apply_redactions,
    mask_secret_spans,
    mask_text,
    merge_spans,
)

__all__ = [
    "REDACT_MARKER",
    "REDACTION_PATTERNS",
    "RedactionPattern",
    "apply_redactions",
    "mask_secret_spans",
    "mask_text",
    "merge_spans",
]
