"""Hidden-text channel decoder — the "invisible ink" defense (M2).

Threat: Unicode's Tag characters (U+E0000 block) render as NOTHING in
every UI, but LLMs read them as text (each tag char maps to one ASCII
char via ord(ch) - 0xE0000). Attackers hide whole payloads this way —
"ASCII smuggling" (Joseph Thacker, 2024); Apple Intelligence shipped
this exact bug in 2025. A rules pass over the visible text never sees it.

Defense: find runs of tag characters and DECODE them back to ASCII, so
the smuggled payload can be scanned by the same rule table. The decoder
is deliberately conservative (runs of 8+ tags) to avoid noise.

Related invisible-text vectors covered as rules instead (see rules.py):
  - zero-width chars / BOM / bidi controls  -> "invisible-unicode"
  - Trojan Source bidi attacks              -> CVE-2021-42574
  - homoglyph keyword evasion               -> "homoglyph-mix"
"""

from __future__ import annotations

import re

# Unicode tag chars for ASCII 0x20..0x7E; 0xE007F is the cancel tag.
_TAG_RUN = re.compile(r"[\U000E0020-\U000E007E]{8,}")

MAX_RUNS = 5  # cap decoded runs per scan (evidence, not forensics)


def extract_hidden_ascii(text: str) -> list[tuple[int, int, str]]:
    """Find invisible tag-char runs and decode them to ASCII.

    Returns (start, end, decoded) tuples — spans point into the ORIGINAL
    text so hits can cite exactly where the hidden channel sits.
    """
    out: list[tuple[int, int, str]] = []
    for match in _TAG_RUN.finditer(text):
        decoded = "".join(chr(ord(ch) - 0xE0000) for ch in match.group())
        out.append((match.start(), match.end(), decoded))
        if len(out) >= MAX_RUNS:
            break
    return out
