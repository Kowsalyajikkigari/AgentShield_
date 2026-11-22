"""Detection engine (M2): rule-based scanning of tool-result text.

Public surface:
    scan(text) -> Verdict   # action ALLOW/REDACT/BLOCK + hits
    RULES                   # the rule table (rules-v1)

Scope: rules-only v1 (no LLM-as-judge) per the cuts in docs/00-PLAN-30DAY.md.
"""

from .decoders import extract_encoded_payloads
from .rules import RULES, Rule
from .scanner import ALLOW, BLOCK, REDACT, Hit, Verdict, decide, scan
from .stego import extract_hidden_ascii

__all__ = [
    "ALLOW",
    "BLOCK",
    "REDACT",
    "Hit",
    "Rule",
    "RULES",
    "Verdict",
    "decide",
    "extract_encoded_payloads",
    "extract_hidden_ascii",
    "scan",
]
