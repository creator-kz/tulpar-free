# SPDX-License-Identifier: BUSL-1.1
"""Журнал аудита routes (handlers live in jobs.py)."""

from __future__ import annotations

from aiohttp import web

from .jobs import journal, journal_csv


def routes() -> list:
    return [web.get("/journal", journal), web.get("/journal.csv", journal_csv)]
