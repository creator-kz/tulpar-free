# SPDX-License-Identifier: BUSL-1.1
"""Tulpar — automated Proxmox VE (KVM) platform appliance."""
__version__ = "1.54.0"
VENDOR = "/usr/lib/tulpar/vendor"


def _vendor() -> None:
    """Python libraries newer than Debian 13 ships (packaging/vendor.lock: the HTTP stack of the console and the HTTP
    clients) come first on the path when the package carries them (docs/SECURITY.md)."""
    import os
    import platform
    import sys
    d = os.path.join(VENDOR, platform.machine())
    if os.path.isdir(d) and d not in sys.path:
        sys.path.insert(0, d)


_vendor()
