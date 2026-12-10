"""Infoblox names on the Ping page (R4-08c): the two columns of the result table and the Ping side of the names bar.

The top is pure (``rows_with_names``, ``addresses``, ``name_column``, ``Measure``: the standard library and the
pure names modules); ``PingNames`` draws, and imports the web stack when it is built. Design: the addendum
``docs/plans/webui-r4-08cd-pages.md`` (1.3, 1.5, 1.6).
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from html import escape

from . import names_lookup, names_text
from .names_text import DESCRIPTION, NAME

LARGE = 2000  # addresses from which the session's copy is read off the event loop


def addresses(rows):
    """The distinct canonical addresses of a Ping result's rows, in order."""
    return names_lookup.distinct(row.get('Address') for row in rows)


def rows_with_names(rows, entries):
    """The display rows with the keys ``Infoblox name`` and ``Description`` (``names_text.cells`` of each row's
    address). ``entries`` None (the box is off) gives the rows as they are: no key is added, so the table, its CSV
    and its copy are what they were. A value a row already has under one of the two keys is the row's own."""
    if entries is None:
        return rows
    cache, named = {}, []
    for row in rows:
        address = row.get('Address')
        if address not in cache:
            cache[address] = names_text.cells(entries.get(names_lookup.canonical(address)))
        found = cache[address]
        named.append({NAME: found['name'], DESCRIPTION: found['description'], **row})
    return named


def _name_html(row):
    text = '' if row.get(NAME) is None else str(row.get(NAME))
    if not text.strip():
        return ''
    muted = ' cn-muted' if names_text.is_word(text) else ''
    return f'<div class="cn-cell{muted}" title="{escape(text, quote=True)}">{escape(text)}</div>'


def name_column(column):
    """``column`` itself, or, for the Infoblox name, the column that draws the three words muted."""
    return replace(column, html=_name_html) if column.key == NAME else column


class Measure:
    """What the session knows of the result on screen, read once for a result and a ``names_revision``.

    ``read`` answers the ``names_text.Counts`` (None when the page was left while a large result was read off the
    event loop); ``entries(job)`` are the session's entries for the rows of that very result, or None."""

    def __init__(self, controller, alive):
        self.controller, self.alive = controller, alive
        self._key = self._counts = self._entries = None
        self._listed = (None, None)  # the addresses of one result: (job, list)

    async def read(self, job, rows, revision, *, view=None):
        key = (job, revision, view)
        if key == self._key:
            return self._counts
        large = len(rows) > LARGE
        if self._listed[0] != job:
            listed = await asyncio.to_thread(addresses, rows) if large else addresses(rows)
            if not self.alive():
                return None
            self._listed = (job, listed)
        listed = self._listed[1]
        options = {'view': view} if view is not None else {}
        find = self.controller.names
        entries = await asyncio.to_thread(find, listed, **options) if large else find(listed, **options)
        if not self.alive():
            return None
        self._key, self._entries, self._counts = key, entries, names_text.counts(listed, entries)
        return self._counts

    def entries(self, job):
        return self._entries if self._key is not None and self._key[0] == job else None


class PingNames:
    """The names bar of the Ping page and the names its table draws.

    ``render_subnets`` builds it once (``build``, between the page's "new results" line and the results region),
    calls ``follow`` from its poll, adds ``version`` to the fingerprint of the results and passes ``entries(job)``
    to ``render_ping_results``. ``started(job)`` marks a Ping this tab started: its result is looked up by itself
    while the box is ticked."""

    def __init__(self, controller, scope, tab, *, say=None, sign_in_started=None):
        from .names_bar import NamesBar
        self.scope = scope
        self.measure = Measure(controller, lambda: scope.alive)
        self._job, self._rows = None, []
        self.bar = NamesBar(controller, scope, 'ping', tab=tab, measure=self._measure, say=say,
                            sign_in_started=sign_in_started, fallback='[data-cn-results]')

    def build(self):
        return self.bar.build()

    def started(self, job):
        self.bar.started(job)

    async def _measure(self):
        return await self.measure.read(self._job, self._rows, (self.bar.revision, self.bar.reads), view=self.bar.requested_view)

    async def follow(self, snapshot, shown, partial_active=False):
        """Bring the bar in line with the session (``snapshot``) and the Ping result **on screen** (``shown``: the
        snapshot the page drew, or is drawing in this very poll). A result that waits for the focus to leave the
        old one is not on screen: nothing is looked up, and nothing is said, for a result the user has not seen.
        Answers whether the page is still there."""
        rows = (getattr(shown, 'result', None) or {}).get('rows') or []
        self._rows, self._job = rows, shown.result_job_id if rows else None
        await self.bar.follow(snapshot, result_job=self._job, visible=bool(rows) and not partial_active)
        return self.scope.alive

    @property
    def version(self):
        """Moves when the table has to be drawn again for the names: the box, a job's end, another result."""
        return (*self.bar.version, self._job if self.bar.shown else None)

    def entries(self, job):
        """The entries ``render_ping_results`` draws for the result ``job``, or None while the box is off."""
        return self.measure.entries(job) if self.bar.shown else None
