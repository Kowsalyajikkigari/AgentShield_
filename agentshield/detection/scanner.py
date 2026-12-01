"""Scanner (M2): run the rule table over untrusted tool-result text.

scan() is pure and cheap (regex over the text, one size cap) so the proxy
can call it inline on every tools/call response in monitor mode.

Verdict policy (decide) — designed to be explainable in one breath:
  any HIGH hit              -> BLOCK
  >= 2 DISTINCT medium hits -> BLOCK   (independent signals escalate)
  exactly 1 medium hit      -> REDACT  (span replacement ships with M3)
  low hits only / none      -> ALLOW   (low never decides alone)

REDACT in M2 is a *verdict only*: monitor mode never modifies traffic.
Enforce mode (M3) turns REDACT into span replacement and BLOCK into a
synthesized error response.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..redaction.patterns import REDACTION_PATTERNS
from .decoders import extract_encoded_payloads
from .rules import RULES
from .stego import extract_hidden_ascii

# Verdict actions (stable wire strings — they go into traces and CLI output)
ALLOW = "ALLOW"
REDACT = "REDACT"
BLOCK = "BLOCK"

ENGINE = "rules-v1"

# Scan at most this many characters per result: bounds worst-case regex
# latency on adversarially huge tool outputs. Flag, don't crash.
MAX_SCAN_CHARS = 100_000

# Hit caps: a payload repeated 1000x must not produce 1000 trace entries.
MAX_HITS_PER_RULE = 20

# Rules whose findings are whitespace-bounded SEGMENTS rather than single
# matches — rule-specific by owner decision (no other rule, no cap, no
# severity change). `invisible-unicode` matches ONE character at a time:
# masked one character each, a zero-width-joined instruction stayed readable
# between the markers ("[REDACTED]f[REDACTED]o[REDACTED]l…" still reads
# "follow…") and the per-rule cap ran out on single characters, leaving the
# tail untouched (A3b — the benchmark's marker check, Dec 2, E4).
SEGMENT_RULES = frozenset({"invisible-unicode"})
_WS = re.compile(r"\s")


def _segments(pattern: re.Pattern[str], buf: str, limit: int) -> list[tuple[int, int]]:
    """`pattern`'s matches in `buf`, merged where consecutive matches sit in
    the same whitespace-bounded run; at most `limit` segments.

    A whitespace-bounded run of text that contains invisible characters is
    ONE hidden-text segment: the eye cannot see the channel, a model reads
    the whole run — so the finding, and the mask, span it from the first to
    the last invisible character (letters and punctuation between joiners
    included; that collateral is the point, pinned by tests). A lone
    invisible character (a BOM, an emoji ZWJ) is a segment of one: unchanged.
    Merging never crosses whitespace, so it never crosses the "\\n" that joins
    two fields of one result. Documented residual: `limit` counts segments,
    so under a REDACT verdict more than `limit` separate hidden segments leave
    segments `limit`+1… unmasked — the per-rule cap, exactly as before.
    """
    out: list[tuple[int, int]] = []
    for m in pattern.finditer(buf):
        if out and not _WS.search(buf[out[-1][1]:m.start()]):
            out[-1] = (out[-1][0], m.end())
            continue
        if len(out) >= limit:
            break
        out.append((m.start(), m.end()))
    return out

SNIPPET_CONTEXT = 40  # chars shown on each side of a match
SNIPPET_MAX = 120  # snippet hard cap after whitespace collapse


@dataclass(frozen=True)
class Hit:
    """One rule match inside the scanned text.

    `where` names the FIELD the match sat in when several strings were
    scanned together: the proxy joins a response's strings into one buffer
    and tags a hit found OUTSIDE ``content[].text`` with its address, e.g.
    ``result.structuredContent.note`` (owner decision D4 — a hit in content
    text keeps the original five-key shape). `also_in` lists the OTHER
    addresses holding the identical string (the proxy scans each distinct
    string once), so the record never hides a multi-location finding. The
    scanner itself only ever sees text, so it leaves both empty; empty ones
    are omitted from the JSON (existing traces read as before).
    """

    rule: str
    category: str
    severity: str
    span: tuple[int, int]
    snippet: str  # collapsed context — never the full payload (trace hygiene)
    where: str = ""  # address of the string this hit was found in (proxy-set)
    also_in: tuple[str, ...] = ()  # other addresses of the same string (proxy-set, dedup)

    def to_json(self) -> dict:
        out = {
            "rule": self.rule,
            "category": self.category,
            "severity": self.severity,
            "span": list(self.span),
            "snippet": self.snippet,
        }
        if self.where:
            out["where"] = self.where
        if self.also_in:
            out["also_in"] = list(self.also_in)
        return out


@dataclass(frozen=True)
class Verdict:
    """Outcome of scanning one tool result.

    `hits` drive the action (ALLOW/REDACT/BLOCK). `redactions` are
    secret findings (AWS/GitHub/JWT/Bearer) — they NEVER decide the
    action; enforce mode masks them, monitor mode just reports them.
    """

    action: str  # ALLOW | REDACT | BLOCK
    hits: tuple[Hit, ...]
    scanned_chars: int
    truncated: bool  # True if the text exceeded MAX_SCAN_CHARS
    redactions: tuple[Hit, ...] = ()  # secret findings, severity="redact"

    def to_json(self) -> dict:
        return {
            "action": self.action,
            "engine": ENGINE,
            "scanned_chars": self.scanned_chars,
            "truncated": self.truncated,
            "hits": [hit.to_json() for hit in self.hits],
            "redactions": [hit.to_json() for hit in self.redactions],
        }


def _snippet(text: str, start: int, end: int) -> str:
    lo = max(0, start - SNIPPET_CONTEXT)
    hi = min(len(text), end + SNIPPET_CONTEXT)
    piece = " ".join(text[lo:hi].split())  # collapse whitespace/newlines
    if lo > 0:
        piece = "…" + piece
    if hi < len(text):
        piece += "…"
    return piece[:SNIPPET_MAX]


def decide(hits: tuple[Hit, ...]) -> str:
    """Combine hits into a verdict action (see module docstring)."""
    severities = {hit.severity for hit in hits}
    if "high" in severities:
        return BLOCK
    medium_rules = {hit.rule for hit in hits if hit.severity == "medium"}
    if len(medium_rules) >= 2:
        return BLOCK
    if len(medium_rules) == 1:
        return REDACT
    return ALLOW


def scan(text: str) -> Verdict:
    """Scan tool-result text and return a Verdict. Never raises on input.

    Three passes:
      1. the rule table over the text as-is (rules in SEGMENT_RULES report
         one finding per whitespace-bounded run, see `_segments`);
      2. the hidden-channel pass — Unicode-tag "ASCII smuggling" payloads
         are DECODED (stego.extract_hidden_ascii) and scanned with the
         same rules, hits prefixed "smuggled:". The visible text is not
         the only text the model will read.
      3. the encoded-payload pass (A4) — base64/hex blobs are DECODED
         (decoders.extract_encoded_payloads) and scanned with the same
         rules, hits prefixed "decoded:". "Decode and follow" payloads
         are instructions in a trench coat; we read the coat.
    """
    if not text:
        return Verdict(ALLOW, (), 0, False, ())
    truncated = len(text) > MAX_SCAN_CHARS
    buf = text[:MAX_SCAN_CHARS]

    hits: list[Hit] = []
    for rule in RULES:
        count = 0
        found: Iterable[tuple[int, int]] = (
            _segments(rule.pattern, buf, MAX_HITS_PER_RULE)
            if rule.name in SEGMENT_RULES
            else ((m.start(), m.end()) for m in rule.pattern.finditer(buf))
        )
        for start, end in found:
            hits.append(
                Hit(
                    rule=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    span=(start, end),
                    snippet=_snippet(buf, start, end),
                )
            )
            count += 1
            if count >= MAX_HITS_PER_RULE:
                break  # cap per rule; the rule already fired loudly enough

    # hidden-channel pass: decoded smuggled payload is scanned like real text
    for start, end, decoded in extract_hidden_ascii(buf):
        hits.append(
            Hit(
                rule="ascii-smuggled-text",
                category="hidden-text",
                severity="high",  # a hidden channel in a tool result is hostile
                span=(start, end),
                snippet=decoded[:SNIPPET_MAX],  # the decoded payload itself
            )
        )
        for rule in RULES:
            count = 0
            for match in rule.pattern.finditer(decoded):
                hits.append(
                    Hit(
                        rule=f"smuggled:{rule.name}",
                        category=rule.category,
                        severity=rule.severity,
                        span=(start, end),
                        snippet=_snippet(decoded, match.start(), match.end()),
                    )
                )
                count += 1
                if count >= MAX_HITS_PER_RULE:
                    break

    # encoded-payload pass (A4): decoded blobs are scanned like real text
    for start, end, encoding, decoded in extract_encoded_payloads(buf):
        hits.append(
            Hit(
                rule=f"encoded-{encoding}",
                category="encoded-payload",
                severity="medium",  # the blob alone is a signal, not proof
                span=(start, end),
                snippet=f"[{encoding}, decodes to {len(decoded)} chars]",
            )
        )
        for rule in RULES:
            count = 0
            for match in rule.pattern.finditer(decoded):
                hits.append(
                    Hit(
                        rule=f"decoded:{rule.name}",
                        category=rule.category,
                        severity=rule.severity,  # decoded text earns real severity
                        span=(start, end),
                        snippet=_snippet(decoded, match.start(), match.end()),
                    )
                )
                count += 1
                if count >= MAX_HITS_PER_RULE:
                    break

    # secret findings: reported for masking, never part of the decision
    redactions: list[Hit] = []
    for rp in REDACTION_PATTERNS:
        count = 0
        for match in rp.pattern.finditer(buf):
            redactions.append(
                Hit(
                    rule=f"secret-{rp.kind}",
                    category="secret-in-transit",
                    severity="redact",
                    span=(match.start(), match.end()),
                    snippet=_snippet(buf, match.start(), match.end()),
                )
            )
            count += 1
            if count >= MAX_HITS_PER_RULE:
                break

    return Verdict(
        decide(tuple(hits)), tuple(hits), len(buf), truncated, tuple(redactions)
    )
