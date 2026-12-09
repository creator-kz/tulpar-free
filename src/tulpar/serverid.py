# SPDX-License-Identifier: BUSL-1.1
"""How the seed tells servers apart (``nodes[].match``: the first boot of the ISO, the provisioning of servers): MAC
addresses in one form, and the placeholders of firmware that identify nothing («To be filled by O.E.M.», zeros)."""
from __future__ import annotations

import re
from typing import Any

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
JUNK_IDS = re.compile(r"^(|0+|none|null|n/?a|default string|not (specified|applicable|available)|"
                      r"to be filled by o\.?e\.?m\.?|system serial number|chassis serial number|"
                      r"0{8}-0{4}-0{4}-0{4}-0{12}|f{8}-f{4}-f{4}-f{4}-f{12}|03000200-0400-0500-0006-000700080009|"
                      r"123456789|xxxxxxxxxx?)$", re.I)


def norm_mac(v: Any) -> str | None:
    s = str(v or "").strip().lower().replace("-", ":")
    if re.fullmatch(r"[0-9a-f]{12}", s):
        s = ":".join(s[i:i + 2] for i in range(0, 12, 2))
    return s if MAC_RE.fullmatch(s) and s not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") else None
