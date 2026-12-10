"""The counts the History list shows for each saved target (ledger D-201): how many rounds the history keeps for it, of
all its runs (``Rounds``), the start of its last round, and how many of its hosts answered in that round
(``Answered``), answered only in an earlier round kept (``Quiet``) or never answered in a round that tested them
(``Unseen``, as ``ping_coverage`` says it; the rest of the hosts are ``Not tested``).

The whole history of a target is folded once, by UTC day of the round's start, into three bit masks a day (seen,
tested, and seen in the day's last round), and kept between pages in a ``TallyCache``. A page then reads the round
table's mark (``PingStore.tally_mark``: the counts and highest ids of the rounds and the runs); when it has not moved,
nothing else is read. When it has, one pass over the ``round_by_run`` index (``PingStore.round_days``) says which days
of which targets changed, and only those are read again: a day that only gained rounds folds the new ones in, a day
that lost some (a prune, a deleted run) is folded again. ``Rounds`` is the sum of the days' round counts, which that
pass already reads: it costs no read of its own. Measured on 1,000,000 rounds of 254 hosts (ledger D-201):
the first fold 2.65 s, nothing new 44 ms, a new round 0.37 s, a prune 0.57 s.

A day keyed by ``CAST(started / 86400 AS INTEGER)`` in SQL and here is the same day. Pure but for the store's reads,
which it is given: ``sqlite3`` is never imported here.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Dict, Optional, Tuple

from cn_tool.utils import ping_history as ph

if TYPE_CHECKING:  # only for the annotations: the store is imported where it is used
    from cn_tool.utils.ping_store import PingStore

_SEEN = str.maketrans({char: "1" if char in ph.SEEN else "0" for char in ph.OBSERVATIONS})
_TESTED = str.maketrans({char: "0" if char in "E?" else "1" for char in ph.OBSERVATIONS})  # E, ? are no evidence
_OBSERVED = str.maketrans("", "", ph.OBSERVATIONS)  # what is left of a round once every observation is taken out


class TallyStopped(Exception):
    """The ``stop`` signal ended a fold before it read every round; what it had read is dropped."""


@dataclass(frozen=True)
class Tally:
    """One saved target's counts: ``hosts`` is the length of its rounds (the size of its host list), ``rounds`` how many
    rounds the history keeps for it (those its runs own, as ``RequestInfo.rounds`` counts them)."""

    last_round: float
    hosts: int
    answered: int
    quiet: int
    unseen: int
    rounds: int


@dataclass
class _Day:
    rounds: int = 0
    top: int = 0  # the highest round id folded
    seen: int = 0
    tested: int = 0
    width: Optional[int] = None  # the length of its rounds; -1 when two differ or a round holds what is no observation
    last: Tuple[float, int] = (float("-inf"), 0)  # (start, id) of its last round
    last_seen: int = 0

    def fold(self, round_id: int, started: float, observations: str) -> None:
        self.rounds += 1
        self.top = max(self.top, round_id)
        if self.width != -1:
            if (self.width is not None and len(observations) != self.width) or observations.translate(_OBSERVED):
                self.width = -1
                return
            self.width = len(observations)
            seen = int(observations.translate(_SEEN), 2) if observations else 0
            self.seen |= seen
            self.tested |= int(observations.translate(_TESTED), 2) if observations else 0
            if (started, round_id) > self.last:
                self.last, self.last_seen = (started, round_id), seen


class TallyCache:
    """The folds of one history file, kept between pages. ``tallies(store)`` gives each saved target's ``Tally``."""

    def __init__(self) -> None:
        self._path: Optional[Path] = None
        self._mark: Optional[Tuple[int, ...]] = None
        self._days: Dict[Tuple[int, int], _Day] = {}
        self._tallies: Dict[int, Optional[Tally]] = {}

    def tallies(self, store: "PingStore", stop: Optional[Callable[[], bool]] = None) -> Dict[int, Optional[Tally]]:
        """``{request id: Tally}`` for every saved target with rounds; ``None`` for one whose rounds disagree on their
        length or hold what is no observation. Read in one snapshot of ``store``. ``stop`` is asked for each round
        read; a stopped fold raises ``TallyStopped`` and leaves the cache as it was before the call."""
        with store.snapshot():
            if self._path != store.path:
                self._path, self._mark, self._days, self._tallies = store.path, None, {}, {}
            mark = store.tally_mark()
            if mark == self._mark:
                return dict(self._tallies)
            days: Dict[Tuple[int, int], _Day] = {}
            changed = set()
            for request_id, day, rounds, top in store.round_days():
                kept = self._days.get((request_id, day))
                if kept is None or (kept.rounds, kept.top) != (rounds, top):
                    changed.add(request_id)
                    kept = _fold_day(store, request_id, day, rounds, top, kept, stop)
                days[(request_id, day)] = kept
            changed.update(request_id for request_id, _ in self._days.keys() - days.keys())  # days that are gone
            by_request: Dict[int, list] = {}
            for (request_id, _), day in days.items():
                by_request.setdefault(request_id, []).append(day)
            tallies = {request_id: self._tallies.get(request_id) if request_id not in changed else _tally(mine)
                       for request_id, mine in by_request.items()}
            self._mark, self._days, self._tallies = mark, days, tallies
            return dict(tallies)


def _fold_day(store, request_id, day, rounds, top, kept, stop) -> _Day:
    """The fold of one day that changed: the rounds after the ones ``kept`` has, when the day only gained some, else
    every round of it again."""
    def read(folded, after):
        for round_id, started, observations in store.day_rounds(request_id, day, after):
            if stop is not None and stop():
                raise TallyStopped()
            folded.fold(round_id, started, observations)
        return folded
    if kept is not None and top > kept.top:
        folded = read(replace(kept), kept.top)  # a copy: the cache stays as it was if the fold is stopped
        if folded.rounds == rounds:
            return folded
    return read(_Day(), 0)  # a new day, or one that lost rounds (a prune, a deleted run)


def _tally(days) -> Optional[Tally]:
    """One target's counts from its days, or None when its rounds disagree on their length."""
    widths = {day.width for day in days}
    if len(widths) != 1 or -1 in widths or None in widths:
        return None
    seen = tested = 0
    for day in days:
        seen, tested = seen | day.seen, tested | day.tested
    last = max(days, key=lambda day: day.last)
    answered = last.last_seen.bit_count()
    return Tally(last_round=last.last[0], hosts=widths.pop(), answered=answered,
                 quiet=seen.bit_count() - answered, unseen=(tested & ~seen).bit_count(),
                 rounds=sum(day.rounds for day in days))
