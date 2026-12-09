# SPDX-License-Identifier: BUSL-1.1
"""The management of the platform's objects beyond the guests (1.26.0, docs/STAGE26.md): the content of storages, the
power of nodes and the EVI tasks, the guest console's link, the SDN of clusters, the components and their jobs. Each
module is the console's handlers' logic without HTTP, on the guests' core (``ozek.guests.core``: ``Caller``, ``Env``,
``Run``, ``Refused``, ``Outcome``); the integration API's operations and the console's forms call it."""
