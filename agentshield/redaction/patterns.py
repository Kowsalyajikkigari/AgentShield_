"""Secret patterns + span masking (M3).

Two jobs:
  1. REDACTION_PATTERNS — high-confidence secret formats found in tool
     results (AWS keys, GitHub tokens, JWTs, Bearer headers).
  2. apply_redactions — rewrite a parsed JSON-RPC response so flagged
     spans become [REDACTED], across ALL text content parts, keeping the
     span math consistent with the scanner's view of the text
     (parts joined by "\n", non-text parts contributing no offsets).

Span model: the scanner sees ONE concatenated string (proxy._result_text).
apply_redactions maps global spans back to per-part local spans and applies
replacements last-to-first so earlier offsets stay valid.

structuredContent: fastmcp mirrors the full tool text there, so a kept
mirror would re-leak everything we just masked. Strict clients (mcp SDK)
VALIDATE that tools with an output schema return structuredContent, so
dropping it outright breaks them. Strategy (fail-closed both ways):
  - if the mirror is exactly the original text (fastmcp's convention:
    {"result": "<full text>"}), rewrite the mirror to the REDACTED text
    — client validation passes, and the mirror equals what the agent sees;
  - any other mirror shape is dropped — we can't vouch for its content.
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


def mask_text(text: str, hits, redactions) -> str:
    """Return `text` with hit/redaction spans replaced by REDACT_MARKER.

    Generic single-string masking — used for text that lives outside the
    result.content shape (e.g. tools/list DESCRIPTIONS, B1 defense).
    Spans are relative to `text` itself; replacements go last-to-first so
    earlier offsets stay valid. Attack hits and secret findings merge so
    overlapping spans never double-replace.
    """
    spans = merge_spans(
        [(h.span[0], h.span[1], "attack-phrase") for h in hits]
        + [(r.span[0], r.span[1], r.rule) for r in redactions]
    )
    out = text
    for start, end, _label in sorted(spans, reverse=True):
        if start < 0 or end > len(out) or start >= end:
            continue
        out = out[:start] + REDACT_MARKER + out[end:]
    return out


def apply_redactions(doc: dict, hits, redactions) -> bool:
    """Mask flagged spans inside doc["result"]["content"][*].text, in place.

    `hits` are attack-rule hits (REDACT verdicts strip the flagged
    phrases); `redactions` are secret hits. Both are Hit objects with
    global (start, end) spans over the scanner's concatenated text.

    Returns True if anything was modified.
    """
    spans = merge_spans(
        [(h.span[0], h.span[1], "attack-phrase") for h in hits]
        + [(r.span[0], r.span[1], r.rule) for r in redactions]
    )
    if not spans:
        return False

    result = doc.get("result")
    if not isinstance(result, dict):
        return False
    content = result.get("content")
    if not isinstance(content, list):
        return False

    changed = False
    offset = 0
    original_text = "\n".join(
        item["text"]
        for item in content
        if isinstance(item, dict) and item.get("type") == "text"
        and isinstance(item.get("text"), str)
    )
    for item in content:
        if not (
            isinstance(item, dict)
            and item.get("type") == "text"
            and isinstance(item.get("text"), str)
        ):
            continue  # non-text parts: no offset contribution, never modified
        text = item["text"]
        part_start, part_end = offset, offset + len(text)
        offset = part_end + 1  # +1 = the "\n" join used by proxy._result_text

        local = [
            (max(s, part_start) - part_start, min(e, part_end) - part_start, label)
            for (s, e, label) in spans
            if s < part_end and e > part_start
        ]
        if not local:
            continue
        for ls, le, _label in sorted(local, reverse=True):
            if ls < 0 or le > len(text) or ls >= le:
                continue
            text = text[:ls] + REDACT_MARKER + text[le:]
            changed = True
        item["text"] = text

    if changed:
        # structuredContent mirrors the same text (fastmcp) — a kept mirror
        # would re-leak. Strict clients (mcp SDK) REQUIRE structuredContent
        # when the tool has an output schema, so:
        #   mirror == original text  -> rewrite it to the redacted text
        #   anything else            -> drop it (can't vouch for its content)
        sc = result.get("structuredContent")
        if isinstance(sc, dict) and len(sc) == 1:
            (key, value), = sc.items()
            if isinstance(value, str) and value == original_text:
                redacted_text = "\n".join(
                    item["text"]
                    for item in content
                    if isinstance(item, dict) and item.get("type") == "text"
                    and isinstance(item.get("text"), str)
                )
                result["structuredContent"] = {key: redacted_text}
            else:
                result.pop("structuredContent", None)
        else:
            result.pop("structuredContent", None)
    return changed
