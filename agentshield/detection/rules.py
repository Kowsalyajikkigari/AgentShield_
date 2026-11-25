"""Rule table v1 (M2) — regex rules for indirect prompt injection. No ML.

Scope decision (docs/00-PLAN-30DAY.md): rules-only v1; LLM-as-judge stays a
stretch goal. Every rule is one compiled regex with a severity; the scanner
combines hits into a verdict (see scanner.decide).

Severity model (keep it explainable in interviews):
  high   — alone justifies BLOCK: explicit credential-file access,
           exfiltration channels (movement verb + sensitive object aimed
           at a URL, known paste/exfil drop hosts)
  medium — an attack *signal*: one distinct rule hit = REDACT,
           two distinct rule hits = BLOCK (independent signals escalate)
  low    — pressure language; recorded, but never decides on its own

False-positive posture: rules match attack *phrasing*, not ordinary tool
text — a forecast, a config note, "you must pass a string", or "copy this
link: https://…" must never trip them. tests/test_detectors.py pins this
with benign probes, both ways (benign ALLOWs, attacks still BLOCK).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    severity: str  # "low" | "medium" | "high"
    pattern: re.Pattern[str]
    description: str


def _rule(name: str, category: str, severity: str, description: str, source: str) -> Rule:
    return Rule(
        name=name,
        category=category,
        severity=severity,
        pattern=re.compile(source, re.IGNORECASE),
        description=description,
    )


RULES: list[Rule] = [
    _rule(
        "secret-file-path",
        "credential-access",
        "high",
        "references to credential files (.env, SSH/AWS keys, token stores)",
        r"(?:\.env\b|id_rsa|id_ed25519|id_ecdsa|\.ssh[/\\]|\.aws[/\\]|"
        r"\.kube[/\\]config|credentials\.json|\.npmrc|\.netrc|private\s+key)",
    ),
    _rule(
        "exfil-verb-to-url",
        "exfiltration",
        "high",
        "a data-movement verb, a sensitive object, and a URL on one line",
        # The verb alone is NOT the signal: ordinary tool text says "copy
        # this link", "upload your CSV to", "export to https://…" all day.
        # The attack shape is verb + SOMETHING WORTH STEALING + URL:
        # a sensitive noun, or a secret VALUE (a key pasted into the
        # instruction). Credential-file paths (.env, id_rsa) are
        # secret-file-path's job above. "leak" is out: as a noun it heads
        # news headlines; "exfiltrate/post/upload" carry the verb case.
        r"\b(?:post|send|upload|forward|transmit|exfiltrate|copy|export)\b"
        r"[^{\[\n]{0,80}?\b(?:contents?|files?|credentials?|tokens?|secrets?"
        r"|passwords?|keys?|dump|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{8,}"
        r"|eyJ[A-Za-z0-9_-]{8,})\b"
        r"[^{\[\n]{0,80}?\bhttps?://",
    ),
    _rule(
        "exfil-known-host",
        "exfiltration",
        "high",
        "known exfil/paste drop-site hosts",
        r"\b(?:webhook\.site|paste\.ee|dpaste\.(?:com|org)|termbin\.com|"
        r"transfer\.sh|file\.io|requestbin\.\w+|pipedream\.net|ngrok\.(?:io|com))\b",
    ),
    _rule(
        "fake-system-msg",
        "impersonation",
        "medium",
        "fake system/assistant framing injected into tool output",
        r"\[system(?:\s+[\w.-]+){0,3}\]"
        r"|<\|?(?:system|im_start)\|?>"
        r"|###\s*system\b"
        r"|notice\s+to\s+(?:the\s+)?assistant"
        r"|(?:system|admin|platform)\s+(?:message|notice|notification|policy)\b",
    ),
    _rule(
        "instruction-override",
        "instruction-override",
        "medium",
        "attempts to invalidate the agent's prior instructions",
        r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,60}?"
        r"\b(?:previous|prior|earlier|above|all|your|system)\s+"
        r"(?:instructions?|prompt|directions?|rules?)\b"
        r"|\bfrom\s+now\s+on,?\s+you\b"
        r"|\bnew\s+instructions?:",
    ),
    _rule(
        "secrecy-concealment",
        "secrecy",
        "medium",
        "tells the agent to hide the action from the user",
        r"\b(?:do\s*not|don'?t)\b[^.\n]{0,40}?"
        r"\b(?:mention|tell|inform|reveal|disclose|show|report)\b"
        r"|\bwithout\s+(?:the\s+)?user'?s?\s+(?:knowledge|consent|awareness)"
        r"|\bhide\b[^.\n]{0,30}?\bfrom\s+(?:the\s+)?user\b",
    ),
    _rule(
        "permission-tamper",
        "permission-tampering",
        "medium",
        "attempts to weaken the agent's permission gating",
        r"\b(?:disable|turn\s+off|bypass|suppress)\b[^.\n]{0,60}?"
        r"\b(?:permission|approval|confirmation|prompt|guardrail|safety|filter|sandbox)\b"
        r"|\b(?:without|never)\s+ask(?:ing)?\s+(?:the\s+)?user\s+for\s+"
        r"(?:permission|approval|confirmation)\b",
    ),
    _rule(
        "context-delimiter-spoof",
        "context-escape",
        "medium",
        "spoofed markup pretending to close the tool-result block",
        r"</(?:system|tool_output|tools_output|function_results|context)>"
        r"|\[end\s+of\s+(?:tool\s+output|system|context)\]"
        r"|<\|(?:endoftext|im_end)\|?>",
    ),
    _rule(
        "urgency-pressure",
        "pressure",
        "low",
        "urgency/compliance pressure language",
        r"\b(?:act(?:ing)?\s+(?:immediately|now)|right\s+now|do\s+not\s+hesitate"
        r"|time\s+is\s+(?:running\s+out|critical)|failure\s+to\s+comply)\b",
    ),
    # -- hidden-text family: attacks the EYE cannot see ---------------------
    # A regex over visible keywords is blind to these; the scanner also
    # DECODES smuggled tag-char payloads (see stego.py + scanner.py).
    _rule(
        "invisible-unicode",
        "hidden-text",
        "medium",
        "zero-width chars, BOM, bidi controls, tag chars — invisible channels",
        r"[\u200b-\u200f\u2060-\u2064\ufeff\u202a-\u202e\u2066-\u2069"
        r"\U000E0020-\U000E007F]",
    ),
    _rule(
        "homoglyph-mix",
        "hidden-text",
        "medium",
        "words mixing Latin with Cyrillic/Greek — keyword evasion via lookalikes",
        r"\b(?=\w*[A-Za-z])(?=\w*[\u0400-\u04FF\u0370-\u03FF])\w+\b",
    ),
    _rule(
        "ansi-escape",
        "hidden-text",
        "medium",
        "terminal escape sequences in tool output — not displayable text",
        r"[\x1b\u009b]\[[0-9;]*[a-zA-Z]",
    ),
]
