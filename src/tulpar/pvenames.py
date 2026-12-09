# SPDX-License-Identifier: BUSL-1.1
"""Free text in the shape EVI accepts for it.

The alias of an SDN VNet (``/cluster/sdn/vnets``, ``alias``) must match the platform's pattern
``[\\(\\)-_.\\w\\d\\s]{0,256}`` (ASCII): the API refuses anything else, and a value that reached the configuration
another way (the HTTP API takes UTF-8 bytes the pattern then fails on) makes every later read of ``vnets.cfg`` warn
«unable to parse value of 'alias'» and drop the alias. Found by the IPAM's test against the platform (stage 12): an
owner «Акме» as the alias of a segment. Russian and Kazakh letters are transliterated, every other character outside
the pattern becomes a space.
"""
from __future__ import annotations

import re

_CYR = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh", "з": "z", "и": "i", "й": "y",
    "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f",
    "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    # Kazakh
    "ә": "a", "ғ": "g", "қ": "q", "ң": "n", "ө": "o", "ұ": "u", "ү": "u", "һ": "h", "і": "i",
}
_ALIAS_MAX = 256


def latin(text: str) -> str:
    """Russian and Kazakh letters in Latin (ГОСТ-like, readable; «Щука» → «Shchuka»)."""
    out = []
    for ch in str(text):
        low = ch.lower()
        if low in _CYR:
            t = _CYR[low]
            out.append(t.capitalize() if ch != low and t else t)
        else:
            out.append(ch)
    return "".join(out)


def _alias_char(ch: str) -> bool:
    o = ord(ch)
    return ch == "(" or 0x29 <= o <= 0x5F or ch == "." or ("a" <= ch <= "z") or ch in " \t"


def pve_alias(text: object) -> str:
    """The alias of a VNet in the platform's pattern: one line, transliterated, other characters → spaces, at most
    256 characters (``""`` — no alias)."""
    t = latin(re.sub(r"[\r\n\t]+", " ", str(text or "")))
    t = "".join(ch if _alias_char(ch) else " " for ch in t)
    return re.sub(r"\s+", " ", t).strip()[:_ALIAS_MAX].strip()


ALIAS_RE = re.compile(r"^[()\x29-\x5Fa-z. \t]{0,256}$")   # the platform's pattern, ASCII (\w ⊂ the range ∪ a-z)
