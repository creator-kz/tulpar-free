# SPDX-License-Identifier: BUSL-1.1
"""Stage 14 (docs/STAGE14.md): resource pools and their quotas, folders and tags of guests.

* :mod:`.pools` — what a guest takes, the usage of a pool, the check of a quota, the priority of a pool (pure);
* :mod:`.folders` — the folder tree and the folder tag of a guest (pure);
* :mod:`.tags` — tags of guests and their colours in the option ``tag-style`` of EVI (pure);
* :mod:`.service` — the inventory service of the console: reconciliation with EVI, the usage, the status for the
  pages and the monitor.
"""
