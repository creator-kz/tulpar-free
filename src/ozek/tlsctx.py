# SPDX-License-Identifier: BUSL-1.1
"""Client TLS contexts of the console's outbound calls: the language model, the Bot API, SMTP, web hooks.

A context loads the system trust store — about 0.7 MB and a few milliseconds each. Built for every request, a burst
of questions to the assistant grew the console by 550 MB (the stress test of 1.13.0: 300 sessions × 3 questions;
the memory freed later stays with the process). The contexts are shared: one per set of extra CAs, built again
every hour, so an updated system store is taken up without a restart. A shared context is never modified."""
from __future__ import annotations

import functools
import ssl
import time

REFRESH_S = 3600


@functools.lru_cache(maxsize=8)
def _context(ca_pem: str, epoch: int) -> ssl.SSLContext:  # noqa: ARG001 - the hour is the key of the refresh
    ctx = ssl.create_default_context()
    if ca_pem:
        try:
            ctx.load_verify_locations(cadata=ca_pem)
        except (ssl.SSLError, ValueError):
            pass    # a broken site CA must not make the system CAs unusable
    return ctx


def client_context(ca_pem: str | None = None) -> ssl.SSLContext:
    """Peers verified with the system CAs and ``ca_pem`` (the site CA), host names checked."""
    return _context(ca_pem or "", int(time.time() // REFRESH_S))
