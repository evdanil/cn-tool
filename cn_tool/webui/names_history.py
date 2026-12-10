"""Infoblox names and the Monitor's history, the worker's side (ledger D-202).

A web Monitor whose names were looked up records them with its rounds: ``RunNames`` is what its run thread asks after
each round (``_Run._record_names``), and the run writes only what changed, to the extra file beside the history
(``PingStore.record_names``). A saved round's current names are a names job like the live Monitor's: ``saved_round``
reads the round's addresses for ``names_lookup.plan`` in one short read, and ``current`` answers a page's names from
the session's ``NamesCache``. Nothing here writes to the history, and no lock is held while Infoblox is asked.
"""
from __future__ import annotations

from threading import Lock

from . import names_lookup, names_text


class RunNames:
    """The names a run records with its rounds: off until a names lookup is asked for its Monitor (``on``), then the
    session's ``NamesCache`` (``names``) for the round's addresses."""

    def __init__(self, names=None, *, on=False, view=None):
        self.names, self.on, self.view = names, on, view
        self.from_first = self._clear = False
        self._first_addresses = ()
        self._canon, self._mark = {}, None
        self._lock = Lock()

    def switch(self, names, view, *, from_first=False, first_addresses=()):
        """Adopt a completed lookup. The next round clears old names wherever the new view has none."""
        with self._lock:
            if names is not self.names or view != self.view:
                self._clear = self.on and self.names is not None and view != self.view
                self._mark = None
                self.from_first = from_first
                self._first_addresses = ()
            else:
                self.from_first = self.from_first or from_first
            if from_first and first_addresses:
                self._first_addresses = tuple(first_addresses)
            self.names, self.view, self.on = names, view, True

    def __call__(self, hosts, rows):
        """The known names, or None if off or unchanged."""
        return self.recording(hosts, rows)[0]

    def recording(self, hosts, rows):
        """Snapshot the round's names and their view together, so a concurrent switch cannot mix views."""
        with self._lock:
            return self._cells(hosts, rows), self.view if self.on else None, self.from_first

    def _cells(self, hosts, rows):
        names, canon = self.names, self._canon
        if not self.on or names is None:
            return None
        addresses = []
        for host in hosts:
            row = rows.get(host)
            text = str((row.get('Address') if row is not None else '') or host)
            if text not in canon:
                canon[text] = names_lookup.canonical(text)
            if canon[text] is not None:
                addresses.append(canon[text])
        if self._first_addresses:
            addresses = list(dict.fromkeys((*self._first_addresses, *addresses)))
            self._first_addresses = ()
        mark = (names, names.changes, tuple(addresses))  # a cache update meanwhile is seen next round
        if mark == self._mark:
            return None
        self._mark = mark
        found = {address: (cells['name'], cells['description'])
                 for address, entry in names.view(addresses).items() for cells in (names_text.cells(entry),)}
        if self._clear:
            for address in addresses:
                found.setdefault(address, ('', ''))
            self._clear = False
        return found


def current(names):
    """``names(address)`` for a saved round's current names: the session's name and description of the address, as
    the page shows them, or None when the session has none."""
    def answer(address):
        entry = names.get(address)
        if entry is None:
            return None
        cells = names_text.cells(entry)
        return cells['name'], cells['description']
    return answer


def record_late(ctx, run_id, hosts, rows, recorded, *, rounds):
    """Save the first-round lookup if it completed after the run closed its last write."""
    from cn_tool.utils.ping_history import history_file
    from cn_tool.utils.ping_store import PingStore, StoreError

    if not run_id or not recorded.from_first:
        return False
    try:
        store = PingStore.open(history_file(ctx), write=True, create=False)
        if store is None:
            return False
        with store:
            names, view, from_first = recorded.recording(hosts, rows)
            return from_first and store.record_late_names(run_id, names or {}, view=view, rounds=rounds)
    except StoreError as error:
        ctx.logger.warning('Ping Monitor - the initial Infoblox names were not recorded: %s', error)
        return False


def saved_round(ctx, round_id):
    """``PingStore.round_addresses`` of a saved round, read before a names job asks Infoblox for its current names:
    one short read, nothing written. None when the round or the history is gone or cannot be read."""
    from cn_tool.utils.ping_history import history_file
    from cn_tool.utils.ping_store import HistoryTooLarge, PingStore, StoreError
    try:
        store = PingStore.open(history_file(ctx), write=False)
        if store is None:
            return None
        with store:
            return store.round_addresses(round_id)
    except (StoreError, HistoryTooLarge) as error:
        ctx.logger.warning('Reading a saved round for its names failed: %s', error)
        return None
