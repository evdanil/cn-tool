"""Infoblox names and the Monitor's history, the worker's side (ledger D-202).

A web Monitor whose names were looked up records them with its rounds: ``RunNames`` is what its run thread asks after
each round (``_Run._record_names``), and the run writes only what changed, to the extra file beside the history
(``PingStore.record_names``). A saved round's current names are a names job like the live Monitor's: ``saved_round``
reads the round's addresses for ``names_lookup.plan`` in one short read, and ``current`` answers a page's names from
the session's ``NamesCache``. Nothing here writes to the history, and no lock is held while Infoblox is asked.
"""
from __future__ import annotations

from . import names_lookup, names_text


class RunNames:
    """The names a run records with its rounds: off until a names lookup is asked for its Monitor (``on``), then the
    session's ``NamesCache`` (``names``) for the round's addresses."""

    def __init__(self):
        self.names, self.on = None, False
        self._canon, self._mark = {}, None

    def __call__(self, hosts, rows):
        """On the run thread, after a round committed: ``{address: (name, description)}`` (``names_text.cells``) that
        the session knows of the round's addresses (a host's ``Address``, or the host when it has none), while names
        are on; None when they are off, or when neither the session's names nor the round's addresses changed since
        the last round (the run then writes nothing)."""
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
        mark = (names.changes, tuple(addresses))  # (changes is read first: a change meanwhile is seen next round)
        if mark == self._mark:
            return None
        self._mark = mark
        return {address: (cells['name'], cells['description'])
                for address, entry in names.view(addresses).items() for cells in (names_text.cells(entry),)}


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
