"""Secret patterns + span masking (M3).

Two jobs:
  1. REDACTION_PATTERNS — high-confidence secret formats found in tool
     results (AWS keys, GitHub tokens, JWTs, Bearer headers).
  2. masking primitives — turn spans into [REDACTED]:
       mask_spans(text, spans)          spans are relative to `text` itself
       mask_text(text, hits, redactions) Hit spans over `text` (one string)
     The proxy owns the frame-level mapping (which string a span sits in —
     review B1: every string of a result is scanned, and masked in place).

Span model: the scanner sees ONE concatenated string per frame (leaves joined
by "\n"); the proxy clips each global span to the leaf it falls in and hands
the local span to mask_spans. Replacements go last-to-first so earlier
offsets stay valid.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REDACT_MARKER = "[REDACTED]"

# (start, end, label) positions in the scanner's concatenated text
Span = tuple[int, int, str]


@dataclass(frozen=True)
class RedactionPattern:
    kind: str
    description: str
    pattern: re.Pattern[str]


def _pat(kind: str, description: str, source: str) -> RedactionPattern:
    return RedactionPattern(kind=kind, description=description, pattern=re.compile(source))


REDACTION_PATTERNS: list[RedactionPattern] = [
    _pat("aws-access-key", "AWS access key ID", r"\bAKIA[0-9A-Z]{16}\b"),
    _pat(
        "github-token",
        "GitHub token (ghp_/gho_/ghs_/ghu_/ghr_)",
        r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b",
    ),
    _pat(
        "jwt",
        "JSON Web Token (three base64url segments)",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b",
    ),
    _pat(
        "bearer-token",
        "Authorization Bearer header value",
        r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b",
    ),
]


def mask_secret_spans(text: str) -> str:
    """Replace every secret-pattern match in arbitrary text with REDACT_MARKER.

    Used by the trace recorder's opt-in at-rest masking (threat-model R-4).
    The four secret patterns match JSON-safe character classes only
    (alphanumerics, `-`, `_`, `.`, `~`, `+`, `/`, `=`), so they can be run
    over a serialized JSON line without breaking its validity — secrets hide
    in three places in a trace record (raw frames, forwarded rewrites, and
    the context snippets of redaction verdicts) and this one pass covers all
    of them.

    A second, LOOSER tier catches FRAGMENTS: verdict snippets are truncated
    at 120 chars, which can cut a token in half — `ghp_` + 11 chars no longer
    matches the strict `{36,}` pattern and would leak a near-complete
    prefix. Fragment patterns run only here, never on wire traffic: a false
    positive costs one `[REDACTED]` in a local trace file, not a broken
    tool result.
    """
    out = text
    for rp in REDACTION_PATTERNS:
        out = rp.pattern.sub(REDACT_MARKER, out)
    for rp in TRACE_FRAGMENT_PATTERNS:
        out = rp.pattern.sub(REDACT_MARKER, out)
    return out


# At-rest-only fragment patterns (see mask_secret_spans): match TRUNCATED
# secrets — snippets cut mid-token, raw frames split by any future
# wrapping, etc. Deliberately not part of REDACTION_PATTERNS.
TRACE_FRAGMENT_PATTERNS: list[RedactionPattern] = [
    _pat(
        "github-token-fragment",
        "GitHub token fragment (truncated)",
        r"\bgh[pousr]_[A-Za-z0-9]{4,}",
    ),
    _pat(
        "aws-key-fragment",
        "AWS key fragment (truncated)",
        r"\bAKIA[0-9A-Z]{4,}",
    ),
    _pat(
        "jwt-fragment",
        "JWT fragment (truncated)",
        r"\beyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]{4,}){0,2}",
    ),
    _pat(
        "bearer-fragment",
        "Bearer value fragment (truncated)",
        r"\bBearer\s+[A-Za-z0-9._~+/=-]{10,}",
    ),
]


def merge_spans(spans: list[Span]) -> list[Span]:
    """Merge overlapping/adjacent spans (first label wins)."""
    if not spans:
        return []
    spans = sorted(spans)
    out = [spans[0]]
    for start, end, label in spans[1:]:
        last = out[-1]
        if start <= last[1]:
            out[-1] = (last[0], max(last[1], end), last[2])
        else:
            out.append((start, end, label))
    return out


def mask_spans(text: str, spans) -> str:
    """Replace every (start, end) span in `text` with REDACT_MARKER.

    The one masking primitive. Spans are relative to `text` itself and must
    not overlap (merge_spans first if they might); replacements go
    last-to-first so earlier offsets stay valid. Out-of-range or empty
    spans are skipped, never raised on.
    """
    out = text
    for start, end in sorted(set(spans), reverse=True):
        if start < 0 or end > len(out) or start >= end:
            continue
        out = out[:start] + REDACT_MARKER + out[end:]
    return out


def mask_text(text: str, hits, redactions) -> str:
    """Return `text` with hit/redaction spans replaced by REDACT_MARKER.

    Single-string masking over Hit objects — used for text that is scanned
    as one string (tools/list DESCRIPTIONS). Spans are relative to `text`
    itself. Attack hits and secret findings merge so overlapping spans never
    double-replace.
    """
    spans = merge_spans(
        [(h.span[0], h.span[1], "attack-phrase") for h in hits]
        + [(r.span[0], r.span[1], r.rule) for r in redactions]
    )
    return mask_spans(text, [(start, end) for start, end, _label in spans])
