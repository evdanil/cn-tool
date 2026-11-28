"""The runs of one saved request read as a series (issue #228; docs/plans/webui-monitor-history-series.md).

A Monitor started from cron records one run of one round each time, hundreds a day under one request. Three views
fold them, all from what is stored already (``run`` and ``round.observations``), with no change to the history file:

- ``days``: the rounds grouped by the UTC day each round started in, with the runs that had a round that day;
- ``day_runs``: the single runs with a round in a date range, each with what its rounds in the range saw;
- ``timeline``: every host's availability over the rounds of a date range, one character per time slot.

The round is the unit and its own start is its time: a run that goes on past midnight is a run of both days, and each
day counts the rounds that happened in it. The fold is pure (``fold_runs``, ``fold_hosts``, ``slots``): it reads the
rows of ``PingStore.series_rounds``, the request's rounds newest first by their own start, whichever run each is in
(two runs of one request can overlap in time), once. An observation string becomes one integer with a byte per host,
so a change between two rounds is an XOR and no Python loop runs over the hosts. A host is *up* in a round for ``!``,
``R`` or ``T`` (``ping_history.SEEN``), *down* for ``.`` or ``U`` and not known otherwise; a round has a *change*
when a host is seen in it and was not in the request's round before it in time, or the reverse (the rule of
``Tracker.add``: seen against not seen, so a step from ``!`` to ``E`` is a change too), in whichever run that round
is: that is what makes consecutive one-round runs one series.

A fold reads at most ``WORK_CHARS`` observation characters and ``WORK_ROUNDS`` rounds, the newest; then it stops and
says ``partial``. A page is a slice of the fold by its offset: the history is live, so a run recorded between two
pages moves the rows by one (Refresh history reads again). ``read`` answers one ``monitor_history`` query of these kinds; ``valid_query``, ``valid_item`` and
``valid_info`` are what the web protocol holds them to. ``sqlite3`` is never imported here.
"""
from __future__ import annotations

import math
import re
import struct
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from cn_tool.utils.ping_history import SEEN, expected_spacing

KINDS = ("days", "day_runs", "timeline")
GROUPS = ("all", "changed", "down")
PAGE_MAX = 1024  # rows of one page: the web tables' "All" (``ping_store.SORTED_PAGE_MAX``)
WORK_CHARS = 32 * 1024 * 1024  # observation characters one fold reads
WORK_ROUNDS = 200_000  # rounds one fold reads
COLUMNS_MAX = 96  # time slots of a strip: a day of quarter hours (it must be read without scrolling sideways)
DOWN = ".U"
SYMBOLS = "-!.~"  # a slot: no round or nothing known, up throughout, down throughout, both
STATES = ("up", "down", "unknown")
DAY_SECONDS = 86400
# (slot, group) in seconds: a strip's slot is the first that is at least the rounds' spacing and keeps the strip to
# COLUMNS_MAX columns; a space separates every ``group`` (always a whole number of slots).
LADDER = (
    (60, 3600), (120, 3600), (300, 3600), (600, 3600), (900, 3600), (1800, 21600), (3600, 21600), (7200, 86400),
    (10800, 86400), (21600, 86400), (43200, 604800), (86400, 604800), (172800, 1209600), (604800, 2419200),
    (1209600, 4838400), (2419200, 9676800),
)

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_CURSOR = re.compile(r"o(0|[1-9][0-9]{0,8})")
_UP = bytes(1 if chr(code) in SEEN else 0 for code in range(256))
_DOWN = bytes(1 if chr(code) in DOWN else 0 for code in range(256))
_SYMBOLS = bytes(ord(SYMBOLS[code]) if code < len(SYMBOLS) else ord("-") for code in range(256))
_QUERY = {"kind", "parent", "cursor", "limit", "sort", "descending", "group", "filter_field", "filter_text",
          "since", "until"}
_DAY_ITEM = {"day", "runs", "rounds", "hosts", "up_min", "up_max", "down_runs", "changed_runs", "changes", "first",
             "last", "partial"}
_RUN_ITEM = {"id", "started", "status", "rounds", "interval", "hosts", "up", "down", "down_rounds", "changes",
             "owned"}
_HOST_ITEM = {"index", "host", "state", "up", "down", "changes", "strip"}
_INFO = {"counts", "partial", "runs", "rounds", "rows"}
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TIMELINE_INFO = {"columns", "slot", "group", "start", "first", "last", "hosts"}
STATUSES = ("running", "lost", "finished", "stopped", "failed")


# --- days ---------------------------------------------------------------------------------------------

def _moment(stamp: object) -> Optional[datetime]:
    """The UTC time of a stamp, None for one no calendar holds. By arithmetic: ``fromtimestamp`` refuses a time
    before 1970 on Windows."""
    try:
        return _EPOCH + timedelta(seconds=stamp)  # type: ignore[arg-type]
    except (OverflowError, ValueError, TypeError):
        return None


def day_of(stamp: float) -> str:
    """The UTC day of a time as ``YYYY-MM-DD``; an empty text for a time no calendar holds."""
    moment = _moment(stamp)
    return "" if moment is None else f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}"


def day_start(day: object) -> Optional[float]:
    """The first second of a ``YYYY-MM-DD`` day in UTC, None for anything else (``2026-02-30`` too)."""
    if not isinstance(day, str) or not _DAY.fullmatch(day):
        return None
    try:
        return (datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc) - _EPOCH).total_seconds()
    except (ValueError, OverflowError):
        return None


def clock(stamp: Optional[float]) -> str:
    """``2026-11-25 10:39:50`` (UTC), the text a run's start is filtered by; empty for no time."""
    moment = _moment(stamp)
    return "" if moment is None else f"{day_of(stamp)} {moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"  # type: ignore[arg-type]


def window(since: Optional[str], until: Optional[str]) -> Tuple[Optional[float], Optional[float]]:
    """The times a date range bounds: from the first second of ``since`` to before the first of the day after
    ``until`` (both days inclusive, either None for no bound)."""
    start = day_start(since) if since else None
    end = day_start(until) if until else None
    return start, None if end is None else end + DAY_SECONDS


def _day_number(stamp: float) -> Optional[int]:
    """The number of a time's UTC day (days since 1970), None when the calendar has no name for it."""
    number = int(stamp // DAY_SECONDS)
    return number if day_of(number * DAY_SECONDS) else None


# --- the fold of runs and days ------------------------------------------------------------------------

def _mask(observations: str, table: bytes = _UP) -> int:
    """One byte per host (1 where ``table`` says so), the first host in the highest byte."""
    return int.from_bytes(observations.encode("latin-1", "replace").translate(table), "big")


def _a_round(when: object, observations: object) -> bool:
    return isinstance(observations, str) and type(when) in (int, float) and math.isfinite(when)  # type: ignore[arg-type]


def fold_runs(
    rows: Iterable[Sequence[Any]], *, since: Optional[float] = None, empty: Iterable[Sequence[Any]] = (),
    work_chars: int = WORK_CHARS, work_rounds: int = WORK_ROUNDS,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """
    The rounds of ``PingStore.series_rounds``' rows (newest round first) folded twice, and whether the fold stopped
    at its work bound with rounds of the window still to read. A round before ``since`` is not counted: it is only
    what the oldest counted round is compared with, and it ends the rows. ``empty`` are the runs without a round
    (``PingStore.series_empty_runs``): each is a run of the day it started in.

    The runs, the one with the newest round first: ``id``, ``started``, ``interval``, ``status``, ``heartbeat``,
    ``host``, ``pid``, and of its rounds in the window: ``rounds``; ``hosts``, ``up`` and ``down`` of the newest;
    ``down_rounds`` (rounds with a host down); ``changes`` (hosts that changed, summed over the rounds); ``last``
    (the newest round's start, the run's own for a run without one).

    The days, newest first, each of the rounds that started in it: ``day`` (empty for a time the calendar has no
    name for), ``runs`` (with a round that day), ``rounds``, ``hosts``, ``up_min`` and ``up_max`` over the rounds,
    ``down_runs`` and ``changed_runs`` (runs with such a round that day), ``changes``, ``first`` and ``last`` (round
    starts), ``partial`` (the oldest day of a fold that stopped at its bound).
    """
    runs: Dict[Any, Dict[str, Any]] = {}
    days: Dict[Optional[int], Dict[str, Any]] = {}
    newer: Optional[Tuple[Dict[str, Any], Dict[str, Any], int, int]] = None  # the round read before: run, day, mask
    chars = rounds = 0
    partial = False

    def day_for(when: float) -> Dict[str, Any]:
        number = _day_number(when)
        group = days.get(number)
        if group is None:
            group = days[number] = dict(number=number, runs=set(), rounds=0, hosts=0, up_min=None, up_max=None,
                                        down=set(), changed=set(), changes=0, first=when, last=when)
        return group

    def run_for(row: Sequence[Any], last: float) -> Dict[str, Any]:
        run_id, started, interval, status, heartbeat, host, pid = row[:7]
        run = runs.get(run_id)
        if run is None:
            run = runs[run_id] = dict(id=run_id, started=started, interval=interval, status=status,
                                      heartbeat=heartbeat, host=host, pid=pid, rounds=0, hosts=0, up=0, down=0,
                                      down_rounds=0, changes=0, last=last)
        return run

    for row in rows:
        when, observations = row[7], row[8]
        if not _a_round(when, observations):
            continue
        mask, length = _mask(observations), len(observations)
        if newer is not None:
            run, group, newer_mask, newer_length = newer
            if length == newer_length and mask != newer_mask:
                changed = (mask ^ newer_mask).bit_count()
                run["changes"] += changed
                group["changes"] += changed
                group["changed"].add(run["id"])
            newer = None
        outside = since is not None and when < since
        if outside or chars >= work_chars or rounds >= work_rounds:
            partial = not outside  # a round of the window that the bound leaves unread
            break
        run, group = run_for(row, when), day_for(when)
        up = mask.bit_count()
        down = observations.count(".") + observations.count("U")
        if not run["rounds"]:
            run.update(hosts=length, up=up, down=down)
        run["rounds"] += 1
        run["down_rounds"] += bool(down)
        group["runs"].add(run["id"])
        group["rounds"] += 1
        group["hosts"] = max(group["hosts"], length)
        group["up_min"] = up if group["up_min"] is None else min(group["up_min"], up)
        group["up_max"] = up if group["up_max"] is None else max(group["up_max"], up)
        if down:
            group["down"].add(run["id"])
        group["first"], group["last"] = min(group["first"], when), max(group["last"], when)
        newer = (run, group, mask, length)
        chars += length
        rounds += 1
    for row in empty:
        started = row[1]
        if row[0] in runs or type(started) not in (int, float) or not math.isfinite(started):
            continue
        day_for(started)["runs"].add(run_for(row, started)["id"])
    ordered = sorted(days.values(), key=lambda group: (group["number"] is not None, group["number"] or 0), reverse=True)
    groups = [dict(day="" if group["number"] is None else day_of(group["number"] * DAY_SECONDS),
                   runs=len(group["runs"]), rounds=group["rounds"], hosts=group["hosts"],
                   up_min=group["up_min"] or 0, up_max=group["up_max"] or 0, down_runs=len(group["down"]),
                   changed_runs=len(group["changed"]), changes=group["changes"], first=group["first"],
                   last=group["last"], partial=False) for group in ordered]
    if partial:
        for group in reversed(groups):
            if group["rounds"]:
                group["partial"] = True
                break
    return sorted(runs.values(), key=lambda run: run["last"], reverse=True), groups, partial


# --- the fold of hosts --------------------------------------------------------------------------------

def slots(start: float, end: float, spacing: Optional[float]) -> Tuple[float, int, int, int]:
    """
    The time slots of a strip over ``start`` to ``end``: ``(start, slot seconds, columns, group seconds)``. The slot
    is the first of ``LADDER`` that is at least the rounds' ``spacing`` (None: any) and gives ``COLUMNS_MAX`` columns
    or fewer; a range that the widest slot cannot hold keeps its newest ``COLUMNS_MAX`` slots (a later ``start``).
    """
    span = max(end - start, 1.0)
    for slot, group in LADDER:
        if (spacing is None or slot >= spacing * 0.99) and span <= slot * COLUMNS_MAX:
            return start, slot, max(1, math.ceil(span / slot)), group
    slot, group = LADDER[-1]
    if span <= slot * COLUMNS_MAX:  # the spacing is wider than the widest slot
        return start, slot, max(1, math.ceil(span / slot)), group
    return end - slot * COLUMNS_MAX, slot, COLUMNS_MAX, group


_BATCH = 255  # rounds whose 0/1 bytes can be summed in one byte per host


class _Counts:
    """Per-host sums over rounds of integers that hold one byte per host (0 or 1, the first host highest). A batch
    of ``_BATCH`` rounds is summed in the bytes, then widened once to 32 bits per host, so that no sum carries into
    a neighbour and no round costs more than an addition."""

    def __init__(self, size: int) -> None:
        self.size, self.batch, self.rounds, self.wide = size, 0, 0, 0

    def add(self, value: int) -> None:
        self.batch += value
        self.rounds += 1
        if self.rounds == _BATCH:
            self._widen()

    def _widen(self) -> None:
        narrow = self.batch.to_bytes(self.size, "big")
        self.wide += int.from_bytes(narrow.decode("latin-1").encode("utf-32-le"), "little")
        self.batch = self.rounds = 0

    def totals(self) -> Tuple[int, ...]:
        self._widen()
        return struct.Struct(f"<{self.size}I").unpack(self.wide.to_bytes(4 * self.size, "little"))


def fold_hosts(
    rows: Iterable[Sequence[Any]], hosts: Sequence[str], *, since: Optional[float] = None,
    until: Optional[float] = None, work_chars: int = WORK_CHARS, work_rounds: int = WORK_ROUNDS,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Every host of the request over the rounds of the rows (newest round first; ``since`` and ``until`` are the
    window's times, the rows end before ``until``): ``index``, ``host``, ``state`` in the newest round drawn, the
    rounds it was ``up`` and ``down`` in, and its ``changes``.

    The second value describes the strip: ``rounds`` and ``runs`` (those drawn), ``partial``, ``columns``, ``slot``
    and ``group`` (seconds), ``start`` (the first slot's time), ``first`` and ``last`` (the oldest and newest round
    drawn), and ``cells``: for each slot, oldest first, one character of ``SYMBOLS`` per host (``strip`` reads a
    host's). Only a round that has a slot is counted: what the numbers say is what the strip shows. A round before
    the first one drawn is only what that one is compared with. A round whose observations do not fit the host list
    is passed over.
    """
    size = len(hosts)
    kept: List[Tuple[float, int, int, Any, str]] = []  # (round start, up, down, run id, observations): newest first
    before: Optional[int] = None  # the round before the oldest kept: what that one is compared with
    chars = 0
    partial = False
    for row in rows:
        when, observations = row[7], row[8]
        if not _a_round(when, observations) or len(observations) != size:
            continue
        encoded = observations.encode("latin-1", "replace")
        outside = since is not None and when < since
        up = int.from_bytes(encoded.translate(_UP), "big")
        if outside or chars >= work_chars or len(kept) >= work_rounds:
            before, partial = up, not outside
            break
        kept.append((float(when), up, int.from_bytes(encoded.translate(_DOWN), "big"), row[0], observations))
        chars += size
    info: Dict[str, Any] = dict(partial=partial, runs=0, rounds=0, hosts=size, columns=0, slot=0, group=0, start=None,
                                first=None, last=None, cells=[])
    blank = [dict(index=index, host=host, state="unknown", up=0, down=0, changes=0) for index, host in enumerate(hosts)]
    if not kept or not size:
        return blank, info
    times = [entry[0] for entry in kept]
    first, last = times[-1], times[0]
    begin = since if since is not None else day_start(day_of(first))
    end = until if until is not None else (day_start(day_of(last)) or last) + DAY_SECONDS
    if begin is None:
        begin = first
    if partial:  # the strip starts where the rounds read start, not at days that were not read
        begin = max(begin, day_start(day_of(first)) or first)
    begin, slot, columns, group = slots(begin, max(end, begin + 1), expected_spacing(times))
    any_up, any_down = [0] * columns, [0] * columns
    ups, downs, changes = _Counts(size), _Counts(size), _Counts(size)
    previous = before
    drawn: List[Tuple[float, int, int, Any, str]] = []
    for entry in reversed(kept):  # oldest first: each round against the one before it in time
        when, up, down = entry[:3]
        column = int((when - begin) // slot)
        if 0 <= column < columns:
            any_up[column] |= up
            any_down[column] |= down
            ups.add(up)
            downs.add(down)
            if previous is not None:
                changes.add(up ^ previous)
            drawn.append(entry)
        previous = up
    if not drawn:
        return blank, dict(info, partial=True)
    cells = [(any_up[column] + 2 * any_down[column]).to_bytes(size, "big").translate(_SYMBOLS).decode("ascii")
             for column in range(columns)]
    up_counts, down_counts, change_counts = ups.totals(), downs.totals(), changes.totals()
    latest = drawn[-1][4]
    items = [dict(index=index, host=host,
                  state="up" if latest[index] in SEEN else "down" if latest[index] in DOWN else "unknown",
                  up=up_counts[index], down=down_counts[index], changes=change_counts[index])
             for index, host in enumerate(hosts)]
    info.update(partial=partial or len(drawn) < len(kept), runs=len({entry[3] for entry in drawn}), rounds=len(drawn),
                columns=columns, slot=slot, group=group, start=begin, first=drawn[0][0], last=drawn[-1][0],
                cells=cells)
    return items, info


def strip(cells: Sequence[str], index: int) -> str:
    """One host's characters over the slots of ``fold_hosts``' ``cells``, oldest first."""
    return "".join(cell[index] for cell in cells)


# --- pages --------------------------------------------------------------------------------------------

def _matches(kind: str, item: Mapping[str, Any], group: str) -> bool:
    if group == "all":
        return True
    if kind == "days":
        return bool(item["changed_runs"] if group == "changed" else item["down_runs"])
    if kind == "day_runs":
        return bool(item["changes"] if group == "changed" else item["down_rounds"])
    return bool(item["changes"] if group == "changed" else item["down"])


def _text(kind: str, item: Mapping[str, Any]) -> str:
    if kind == "days":
        return item["day"] or "unknown"
    if kind == "day_runs":
        return f"{clock(item['started'])} utc {item['status']}"
    return str(item["host"])


def select(
    kind: str, items: Sequence[Dict[str, Any]], *, group: str = "all", text: str = "", offset: int = 0,
    limit: int = PAGE_MAX,
) -> Tuple[List[Dict[str, Any]], int, Dict[str, int]]:
    """One page of a fold: the items the quick filter ``text`` and the ``group`` leave, from ``offset``; how many
    they are; and the count of each group among those the text leaves (``all`` too)."""
    pattern = text.casefold()
    found = [item for item in items if pattern in _text(kind, item).casefold()] if pattern else list(items)
    counts = {name: sum(1 for item in found if _matches(kind, item, name)) for name in GROUPS}
    chosen = found if group == "all" else [item for item in found if _matches(kind, item, group)]
    return chosen[offset:offset + limit], len(chosen), counts


# --- validation ---------------------------------------------------------------------------------------

def _integer(value: object, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= 2**63 - 1


def _number(value: object) -> bool:
    return _integer(value, -(2**63)) or (type(value) is float and math.isfinite(value))


def valid_day(value: object) -> bool:
    """None, or a ``YYYY-MM-DD`` day the calendar holds."""
    return value is None or day_start(value) is not None


def valid_query(query: object) -> bool:
    """Whether ``query`` (the fields of a ``monitor_history`` query, without its ``query_id``) is one of these
    kinds': every field present, the order fixed (newest first, the hosts in the request's order), the group one of
    ``GROUPS``, the text the quick filter's, the dates days in order, the cursor an offset."""
    if not isinstance(query, Mapping) or set(query) != _QUERY:
        return False
    cursor, since, until = query["cursor"], query["since"], query["until"]
    return (query["kind"] in KINDS and _integer(query["parent"], 1) and _integer(query["limit"], 1)
            and query["limit"] <= PAGE_MAX
            and (cursor is None or (isinstance(cursor, str) and _CURSOR.fullmatch(cursor) is not None))
            and query["sort"] == "" and query["descending"] is False and query["group"] in GROUPS
            and query["filter_field"] == "any"
            and isinstance(query["filter_text"], str) and len(query["filter_text"]) <= 256
            and valid_day(since) and valid_day(until) and not (since and until and since > until))


def valid_item(kind: str, item: object) -> bool:
    """Whether ``item`` is a row of a page of ``kind``."""
    if not isinstance(item, dict):
        return False
    if kind == "days":
        return (set(item) == _DAY_ITEM and (item["day"] == "" or day_start(item["day"]) is not None)
                and all(_integer(item[key]) for key in ("runs", "rounds", "hosts", "up_min", "up_max", "down_runs",
                                                        "changed_runs", "changes"))
                and _number(item["first"]) and _number(item["last"]) and type(item["partial"]) is bool)
    if kind == "day_runs":
        from cn_tool.utils.ping_history import _history_run_id

        return (set(item) == _RUN_ITEM and _history_run_id(item["id"]) and _number(item["started"])
                and item["status"] in STATUSES and (item["interval"] is None or _number(item["interval"]))
                and all(_integer(item[key]) for key in ("rounds", "hosts", "up", "down", "down_rounds", "changes"))
                and type(item["owned"]) is bool)
    if kind == "timeline":
        return (set(item) == _HOST_ITEM and _integer(item["index"]) and isinstance(item["host"], str)
                and len(item["host"]) <= 8192 and item["state"] in STATES
                and all(_integer(item[key]) for key in ("up", "down", "changes"))
                and isinstance(item["strip"], str) and len(item["strip"]) <= COLUMNS_MAX
                and not item["strip"].strip(SYMBOLS))
    return False


def valid_info(info: object) -> bool:
    """Whether ``info`` is the ``series`` of an answer: the group counts, ``partial``, the runs and rounds read, the
    ``rows`` before the quick filter and the group, and for a timeline its strip (``columns``, ``slot``, ``group``, ``start``, ``first``, ``last``, ``hosts``)."""
    if not isinstance(info, dict) or set(info) not in (_INFO, _INFO | _TIMELINE_INFO):
        return False
    counts = info["counts"]
    if (not isinstance(counts, dict) or set(counts) != set(GROUPS) or not all(_integer(n) for n in counts.values())
            or type(info["partial"]) is not bool
            or not all(_integer(info[key]) for key in ("runs", "rounds", "rows"))):
        return False
    if "columns" not in info:
        return True
    return (_integer(info["columns"]) and info["columns"] <= COLUMNS_MAX and _integer(info["slot"])
            and _integer(info["group"]) and _integer(info["hosts"])
            and all(info[key] is None or _number(info[key]) for key in ("start", "first", "last")))


# --- the reader ---------------------------------------------------------------------------------------

def page(
    store: Any, query: Mapping[str, Any], *, now: float, this_host: str, pid_alive: Callable[[int], bool],
) -> Dict[str, Any]:
    """One page of a valid ``query`` from an open store: ``items``, ``next_cursor``, ``total`` and ``series``."""
    kind, request_id, limit = query["kind"], query["parent"], query["limit"]
    offset = int(query["cursor"][1:]) if query["cursor"] else 0
    since, until = window(query["since"], query["until"])
    with store.snapshot():
        return _page(store, query, kind, request_id, limit, offset, since, until, now, this_host, pid_alive)


def _page(store, query, kind, request_id, limit, offset, since, until, now, this_host, pid_alive):  # type: ignore[no-untyped-def]
    from cn_tool.utils.ping_history import run_state

    rows = store.series_rounds(request_id, since=since, before=until, limit=WORK_ROUNDS)
    try:
        if kind == "timeline":
            hosts = store.request_hosts(request_id)
            folded, info = fold_hosts(rows, hosts, since=since, until=until)
            cells = info.pop("cells", [])
            chosen, total, counts = select(kind, folded, group=query["group"], text=query["filter_text"],
                                           offset=offset, limit=limit)
            items = [dict(item, strip=strip(cells, item["index"])) for item in chosen]
            series = dict(info, counts=counts, rows=len(folded))
        else:
            runs, days, partial = fold_runs(rows, since=since,
                                            empty=store.series_empty_runs(request_id, since=since, before=until,
                                                                          limit=WORK_ROUNDS))
            rounds = sum(run["rounds"] for run in runs)
            if kind == "days":
                folded = days
            else:
                folded = [dict(id=run["id"], started=run["started"], interval=run["interval"], rounds=run["rounds"],
                               hosts=run["hosts"], up=run["up"], down=run["down"], down_rounds=run["down_rounds"],
                               changes=run["changes"], owned=False,
                               status=run_state(run["status"], heartbeat=run["heartbeat"], interval=run["interval"],
                                                host=run["host"], pid=run["pid"], now=now, this_host=this_host,
                                                pid_alive=pid_alive))
                          for run in runs]
            items, total, counts = select(kind, folded, group=query["group"], text=query["filter_text"],
                                          offset=offset, limit=limit)
            series = dict(counts=counts, partial=partial, runs=len(runs), rounds=rounds, rows=len(folded))
    finally:
        rows.close()
    following = offset + len(items)
    return dict(items=items, next_cursor=f"o{following}" if items and following < total else None, error=None,
                total=total, series=series)


def read(ctx: object, query: Mapping[str, object]) -> Dict[str, object]:
    """Answer one ``monitor_history`` query of ``KINDS`` from the configured history, as ``read_monitor_history``
    answers the others: ``invalid`` for a query that is not one, ``expired`` for a request that is gone (or no
    history file), ``too_large`` for a host list too large to read, a sentence for a store that cannot be read."""
    import socket
    import time

    from cn_tool.utils import oscompat
    from cn_tool.utils.ping_history import history_file
    from cn_tool.utils.ping_store import HistoryExpired, HistoryTooLarge, PingStore, StoreError

    def result(error: object) -> Dict[str, object]:
        return {"items": [], "next_cursor": None, "error": error}

    if not valid_query(query):
        return result("invalid")
    path = history_file(ctx)
    try:
        store = PingStore.open(path, write=False)
        if store is None:
            return result("expired")
        with store:
            answer = page(store, query, now=time.time(), this_host=socket.gethostname(),
                          pid_alive=oscompat.pid_exists)
        if not all(valid_item(str(query["kind"]), item) for item in answer["items"]) or not valid_info(answer["series"]):
            raise StoreError(f"cannot read {path}: invalid history page data")
        return answer
    except HistoryExpired:
        return result("expired")
    except HistoryTooLarge:
        return result("too_large")
    except StoreError as error:
        logger = getattr(ctx, "logger", None)
        if logger is not None:
            logger.warning("Monitor history read failed: %s", error)
        return result("Unable to read monitor history. Check the configured history file and application logs.")
