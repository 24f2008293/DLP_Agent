"""Undo common tricks used to hide identifiers from pattern matching.

- invisible characters: zero-width space/joiner, word joiner, BOM, soft hyphen,
  left-to-right / right-to-left marks and other Unicode "format" characters
- look-alike characters: full-width digits and letters (NFKC)
- unusual separators between characters of one identifier:
  4111.1111.1111.1111, 4111/1111/1111/1111, 2345·6789·0123, A B C P D 1 2 3 4 F,
  ABCPD_1234_F, 4111 - 1111 - 1111 - 1111, non-breaking or thin spaces
"""

from __future__ import annotations

import re
import unicodedata

# Unicode category Cf = invisible formatting characters; soft hyphen is Cf too.
_EXTRA_INVISIBLE = {"\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u3164", "\uffa0"}

# unusual spaces (non-breaking, thin, figure, ideographic ...) count as separators
_ODD_SPACES = "\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000"
# separators that hide an identifier: punctuation, dashes, bullets, odd spaces
_PUNCT = r"\.\-_/\\|·•‧∙⋅‐‑‒–—―−~*+" + _ODD_SPACES
# digit [seps] digit -> digit space digit (card / Aadhaar patterns accept single spaces);
# normal spaces count here too, so "4111 - 1111" and double spaces are caught
_DIGIT_SEP = re.compile(rf"(?<=\d)[ {_PUNCT}]{{1,3}}(?=\d)")
# CAPITAL/digit [punctuation] CAPITAL/digit, at least one a letter -> joined (PAN, GSTIN, TAN).
# Normal spaces are NOT joined here, so ordinary words stay apart.
_ALNUM_SEP = re.compile(rf"(?<=[A-Z0-9])[{_PUNCT}]{{1,3}}(?=[A-Z0-9])")
# spaced-out single characters: "A B C P D 1 2 3 4 F" -> "ABCPD1234F" (5 or more in a row)
_SPACED = re.compile(rf"(?<![A-Za-z0-9])(?:[A-Z0-9][ {_PUNCT}]){{4,}}[A-Z0-9](?![A-Za-z0-9])")


def _invisible(ch: str) -> bool:
    return unicodedata.category(ch) == "Cf" or ch in _EXTRA_INVISIBLE


def strip_invisible(text: str) -> str:
    return "".join(ch for ch in text if not _invisible(ch))


_MARK = "\x01"
# invisible character(s) between two digits act as a separator ("4111<ZWJ>1111" -> "4111 1111")
_MARK_BETWEEN_DIGITS = re.compile(r"(?<=\d)[\x01 ]*\x01[\x01 ]*(?=\d)")


def deobfuscate(text: str) -> str:
    """Text with invisible characters removed, look-alikes folded and separators normalised."""
    t = "".join(_MARK if _invisible(ch) else ch for ch in text)
    t = _MARK_BETWEEN_DIGITS.sub(" ", t).replace(_MARK, "")   # elsewhere invisible chars are removed
    t = unicodedata.normalize("NFKC", t)
    t = _SPACED.sub(lambda m: re.sub(rf"[ {_PUNCT}]", "", m.group(0)), t)
    t = _DIGIT_SEP.sub(" ", t)

    def _join(m: re.Match) -> str:
        a, b = t[m.start() - 1], t[m.end()]
        return "" if (a.isalpha() or b.isalpha()) else m.group(0)
    return _ALNUM_SEP.sub(_join, t)


def canonical(value: str) -> str:
    """Comparable form of a matched value (letters and digits only, upper case)."""
    return re.sub(r"[^0-9A-Za-z]", "", unicodedata.normalize("NFKC", strip_invisible(value))).upper()


_NUMBER_GROUPS = {(4, 4, 4), (4, 4, 4, 4), (4, 4, 4, 4, 3), (4, 6, 5), (4, 6, 4)}


def plausible_grouping(value: str) -> bool:
    """A number found only after de-obfuscation must still be grouped like a real
    card / Aadhaar (4-4-4-4, 4-6-5, 4-4-4) or be one unbroken run of digits
    (invisible characters removed). Timestamps and version numbers split into
    other group sizes (2-2-2-6...), so they are not reported."""
    groups = tuple(len(g) for g in re.split(r"[ \-]", value.strip()) if g)
    if not all(re.fullmatch(r"\d+", g) for g in re.split(r"[ \-]", value.strip()) if g):
        return True              # not a pure number (PAN, GSTIN ...): no grouping rule
    return len(groups) == 1 or groups in _NUMBER_GROUPS
