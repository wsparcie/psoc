"""Domain fuzzing and scoring for lookalike/typosquat detection.

Scoring:
  - Edit distance (Levenshtein) normalized to [0, 1]
  - Homoglyph substitution detection
  - Subdomain wrapping (evil.legitdomain.com pattern)
  - Keyword insertion/prefix
"""

from __future__ import annotations

import re
import unicodedata


# Common homoglyph pairs (lookalike characters)
_HOMOGLYPHS: dict[str, str] = {
    "0": "o", "1": "l", "i": "1", "l": "1", "rn": "m",
    "vv": "w", "cl": "d", "ė": "e", "ä": "a", "ö": "o",
    "ü": "u", "ñ": "n", "é": "e", "à": "a", "ó": "o",
    "а": "a", "е": "e", "о": "o", "с": "c", "р": "p",  # Cyrillic lookalikes
}


def _normalize_homoglyphs(s: str) -> str:
    """Normalize homoglyphs to ASCII equivalents."""
    # Unicode normalize first (NFKD decompose accents)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.lower()
    for src, dst in _HOMOGLYPHS.items():
        s = s.replace(src, dst)
    return s


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def score_domain(candidate: str, owned: str) -> float:
    """Return a threat score [0.0, 1.0] for a candidate vs owned domain.

    1.0 = highly suspicious (perfect homoglyph), 0.0 = unrelated.
    """
    c = candidate.lower().strip(".")
    o = owned.lower().strip(".")

    # Exact match — it's the real domain, skip
    if c == o:
        return 0.0

    # Strip www/mail prefixes for comparison
    c_bare = re.sub(r"^(www|mail|smtp|ftp|cpanel)\.", "", c)
    o_bare = re.sub(r"^(www|mail|smtp|ftp|cpanel)\.", "", o)

    # Subdomain wrapping: evil.owned.com → suspicious
    if c_bare.endswith("." + o_bare):
        return 0.6

    # Normalize homoglyphs for comparison
    c_norm = _normalize_homoglyphs(c_bare)
    o_norm = _normalize_homoglyphs(o_bare)

    if c_norm == o_norm:
        # Only difference is homoglyphs → highest suspicion
        return 0.95

    # Edit distance on bare labels
    dist = _levenshtein(c_bare, o_bare)
    max_len = max(len(c_bare), len(o_bare))
    if max_len == 0:
        return 0.0

    similarity = 1.0 - dist / max_len

    # Keyword insertion score
    # e.g. "mybank-secure.com" vs "mybank.com" — owned is substring
    o_root = o_bare.split(".")[0]
    c_root = c_bare.split(".")[0]
    if o_root in c_root and c_root != o_root:
        keyword_score = 0.7
    else:
        keyword_score = 0.0

    return max(similarity * 0.9, keyword_score)


def is_suspicious(candidate: str, owned_domains: list[str], threshold: float = 0.6) -> tuple[bool, float, str]:
    """Return (suspicious, score, matched_domain) for the best match."""
    best_score = 0.0
    best_domain = ""
    for owned in owned_domains:
        s = score_domain(candidate, owned)
        if s > best_score:
            best_score = s
            best_domain = owned
    return best_score >= threshold, best_score, best_domain
