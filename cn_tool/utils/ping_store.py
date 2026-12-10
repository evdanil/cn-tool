"""The Ping Monitor's history store: SQLite through the standard library's ``sqlite3``.

One file per machine (WAL does not work over a network file system). A ``request`` is a canonical
set of targets and TCP ports with its host list; a ``run`` is one process recording it; a ``round``
holds one character per host of the request's host list (``observations``) and a ``result`` row for
every host it saw. ``PingStore.open`` gives a writer, which creates the schema in an empty file, or a
reader, which never creates, alters, prunes or writes anything (docs/plans/2026-10-ping-monitor-plan.md,
section 3.3).

``sqlite3`` is imported inside the functions that use it: the loader imports every module at start,
and ``cn --help`` must not pay for it. Times are UTC epoch seconds. Every failure is a ``StoreError``
whose text completes ``cn: monitor: history: <message>``.
"""
from __future__ import annotations

import json
import math
import re
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from cn_tool.utils.ping_history import ANY_FIELD, GAP_FACTOR, filter_matches

if TYPE_CHECKING:  # only for the annotations: sqlite3 is imported where it is used
    import sqlite3
    from types import ModuleType

SCHEMA_VERSION = 1
RUN_STATUSES = ("running", "finished", "stopped", "failed")
_FINAL_STATUSES = RUN_STATUSES[1:]
_BUSY_TIMEOUT = 10  # seconds a connection waits for another one's write lock
_DELETE_LOCK_SECONDS = 3.0  # leave time for other monitors to acquire the writer lock
MAX_HISTORY_DELETE = 100  # bound the selection sent by History and checked under the writer lock
_DELETE_PROGRESS_OPCODES = 1000
_DAY = 86400
# sweep(): at most this many result rows in a batch, so that no write lock is held for long (22 batches, the longest
# 0.44 s, for 30 days of the README's /24: 43,200 rounds, 4.3 million result rows); the pause between two batches is
# over SQLite's longest busy-retry step (100 ms), so that a run waiting for the lock gets it.
_SWEEP_RESULTS = 200_000
_SWEEP_BATCH = 5000  # rounds looked at in one read
_SWEEP_PAUSE = 0.15  # seconds
_PREFIX = re.compile(r"[0-9a-fA-F]{4,}")
Cursor = Tuple[float, int]  # (started, id) of a round: where the next page of rounds starts
ID_MESSAGE = "'{prefix}' is not a request ID: give 4 or more hex digits"

# Positional over the request's host list, so the characters and the list are part of the schema:
# changing either's meaning bumps SCHEMA_VERSION. executescript() would commit the transaction the
# statements run in, so they are executed one by one.
_SCHEMA = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE request (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE NOT NULL,"
    " targets TEXT NOT NULL, tcp_ports TEXT NOT NULL, hosts TEXT NOT NULL)",
    "CREATE TABLE run (id TEXT PRIMARY KEY,"
    " request_id INTEGER NOT NULL REFERENCES request ON DELETE CASCADE,"
    " source TEXT, started REAL NOT NULL, interval REAL, until REAL,"
    " host TEXT NOT NULL, pid INTEGER NOT NULL, heartbeat REAL NOT NULL, round_seconds REAL,"
    " ended REAL, status TEXT NOT NULL)",
    "CREATE TABLE round (id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " run_id TEXT NOT NULL REFERENCES run ON DELETE CASCADE,"
    " started REAL NOT NULL, observations TEXT NOT NULL, answered INTEGER NOT NULL)",
    "CREATE TABLE result (round_id INTEGER NOT NULL REFERENCES round ON DELETE CASCADE,"
    " host TEXT NOT NULL, address TEXT NOT NULL, t REAL NOT NULL,"
    " result TEXT NOT NULL, tcp TEXT, PRIMARY KEY (round_id, host)) WITHOUT ROWID",
    "CREATE INDEX run_by_request ON run (request_id, started)",
    "CREATE INDEX round_by_run ON round (run_id, started)",
)

# The five tables above are the whole file, as cn-mon and every earlier cn read it (cn-mon refuses a file with a table
# it does not know): what cn keeps besides, the descriptions of saved targets (ledger D-201) and the names a run
# recorded (D-202), is in a file of its own beside it, ``ping_extra`` (``<history file>-extra``).
DESCRIPTION_MAX = 1024  # characters of a description or a name kept there (names_text.CELL_MAX)

_RUN_COLUMNS = (
    "run.id, run.request_id, run.source, run.started, run.interval, run.until, run.host, run.pid,"
    " run.heartbeat, run.round_seconds, run.ended, run.status,"
    " (SELECT COUNT(*) FROM round WHERE round.run_id = run.id)"
)
_ROUNDS = "FROM round JOIN run ON run.id = round.run_id"
_UNOWNED = "NOT EXISTS (SELECT 1 FROM run WHERE run.id = round.run_id)"  # a round that delete() left without its run



_SERIES_CHUNK = 500  # rounds whose observations ``series_rounds`` reads at a time
# What a sorted page of requests sorts by and filters on: the three columns of before, then the description and the
# counts of the targets' rounds (ledger D-201), Rounds first. The history reader and the worker's protocol check read
# this list.
REQUEST_FIELDS = ('targets', 'ports', 'hosts', 'description', 'rounds', 'last_round', 'answered', 'quiet', 'unseen')
# The rows of one sorted host page (a saved round, Show Available): the web "All" page size.
SORTED_PAGE_MAX = 1024

class StoreError(Exception):
    """One line for ``cn: monitor: history: <message>``."""


@dataclass(frozen=True)
class RunInfo:
    """A ``run`` row, and the number of its rounds still stored."""

    id: str
    request_id: int
    source: Optional[str]
    started: float
    interval: Optional[float]
    until: Optional[float]
    host: str
    pid: int
    heartbeat: float
    round_seconds: Optional[float]
    ended: Optional[float]
    status: str
    rounds: int


class AlreadyRunning(Exception):
    """Admission was refused because this request already has a live run."""

    def __init__(self, run: RunInfo) -> None:
        self.run = run
        super().__init__(f"run {run.id} is already running")


class DeletionTimedOut(StoreError):
    """Atomic deletion exceeded its write-lock budget and was rolled back."""


class HistoryExpired(Exception):
    """A live history page's parent or cursor no longer exists."""


class HistoryTooLarge(Exception):
    """A saved request exceeds the bounded history template response."""


@dataclass(frozen=True)
class RequestInfo:
    """A ``request`` row with its counts: rounds of every run, the first and last round start, its newest run, and
    its runs whose row says ``running`` (live or lost: ``ping_history.run_state`` tells), newest first."""

    id: int
    key: str
    targets: Tuple[str, ...]
    tcp_ports: Tuple[int, ...]
    hosts: Tuple[str, ...]
    runs: int
    rounds: int
    first_round: Optional[float]
    last_round: Optional[float]
    newest_run: Optional[RunInfo]
    running: Tuple[RunInfo, ...] = ()


@dataclass(frozen=True)
class Deletion:
    """What ``PingStore.delete`` did: the requests it deleted, with their counts as read in its transaction; when a run
    of them was going on (``going_on``), nothing was deleted and ``requests`` are those it would have deleted."""

    requests: Tuple[RequestInfo, ...]
    going_on: Tuple[RunInfo, ...] = ()


@dataclass(frozen=True)
class ResultRow:
    """The details of one host seen in a round; ``tcp`` maps a port to its state."""

    host: str
    address: str
    t: float
    result: str
    tcp: Optional[Dict[int, str]] = None


@dataclass(frozen=True)
class StoredRound:
    """A stored round, its run's ``interval`` (``None`` for a one-round run) and its rows sorted by host."""

    id: int
    run_id: str
    started: float
    interval: Optional[float]
    observations: str
    answered: int
    rows: Tuple[ResultRow, ...]


def _request_id(
    connection: "sqlite3.Connection", key: str, targets: Sequence[str], tcp_ports: Sequence[int], hosts: Sequence[str]
) -> int:
    row = connection.execute("SELECT id FROM request WHERE key = ?", (key,)).fetchone()
    if row is not None:
        return int(row[0])
    cursor = connection.execute(
        "INSERT INTO request (key, targets, tcp_ports, hosts) VALUES (?, ?, ?, ?)",
        (key, _dump(list(targets)), _dump(sorted(int(port) for port in tcp_ports)), _dump(list(hosts))),
    )
    return int(cursor.lastrowid)


def _insert_run(
    connection: "sqlite3.Connection", run_id: str, request_id: int, *, source: Optional[str], started: float,
    interval: Optional[float], until: Optional[float], host: str, pid: int, heartbeat: Optional[float] = None,
) -> None:
    connection.execute(
        "INSERT INTO run (id, request_id, source, started, interval, until, host, pid, heartbeat, status)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running')",
        (run_id, request_id, source, started, interval, until, host, pid, started if heartbeat is None else heartbeat),
    )


def _utc(value: float) -> str:
    """A start as the history list shows it, ``2026-12-08 10:39:50 UTC``."""
    from datetime import datetime, timezone
    try:
        return datetime.fromtimestamp(value, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (OverflowError, OSError, ValueError):
        return str(value)


def _sqlite3() -> "ModuleType":
    """The ``sqlite3`` module; a Python built without SQLite headers has none."""
    try:
        import sqlite3
    except ImportError as error:
        raise StoreError("this Python has no sqlite3 module") from error
    return sqlite3


@contextmanager
def _reported(verb: str, path: Path) -> Iterator[None]:
    """Turn a ``sqlite3.Error`` into ``StoreError("cannot <verb> <path>: <reason>")``."""
    sqlite3 = _sqlite3()
    try:
        yield
    except sqlite3.Error as error:
        raise StoreError(f"cannot {verb} {path}: {error}") from error


def _exists(path: Path) -> bool:
    """Whether the history is there for a reader; a directory on the way it cannot search is a ``StoreError``, as
    ``Path.exists`` raises there instead of answering False."""
    try:
        return path.exists()
    except OSError as error:
        raise StoreError(f"cannot read {path}: {error.strerror or error}") from error


def _uri(path: Path, mode: str) -> str:
    """The ``file:`` URI of ``path`` that opens the file as it is and never creates it: ``mode`` is ``ro`` or ``rw``. A
    Windows UNC path (``\\\\server\\share\\...``) turns into a URI with a host, which SQLite refuses: its name goes
    after ``file:`` as it is, escaped, which SQLite reads as a path."""
    uri = path.absolute().as_uri()
    if not uri.startswith("file:///"):
        from urllib.parse import quote

        uri = "file:" + quote(str(path.absolute()), safe="\\/:")
    return f"{uri}?mode={mode}"


def _reader_uri(path: Path) -> str:
    """The read-only ``file:`` URI of ``path``."""
    return _uri(path, "ro")


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _dump_tcp(tcp: Optional[Dict[int, str]]) -> Optional[str]:
    return None if tcp is None else _dump({str(port): state for port, state in sorted(tcp.items())})


def _load_tcp(text: Optional[str]) -> Optional[Dict[int, str]]:
    return None if text is None else {int(port): state for port, state in json.loads(text).items()}


def _host_names(text: str) -> Iterator[str]:
    """Decode host names one at a time from the request's JSON array."""
    decoder = json.JSONDecoder()
    pos = 0

    def whitespace(index: int) -> int:
        while index < len(text) and text[index] in " \t\r\n":
            index += 1
        return index

    pos = whitespace(pos)
    if pos >= len(text) or text[pos] != "[":
        raise ValueError("invalid hosts array")
    pos = whitespace(pos + 1)
    while pos < len(text) and text[pos] != "]":
        host, pos = decoder.raw_decode(text, pos)
        if not isinstance(host, str):
            raise ValueError("invalid host")
        yield host
        pos = whitespace(pos)
        if pos < len(text) and text[pos] == ",":
            pos = whitespace(pos + 1)
            if pos >= len(text) or text[pos] == "]":
                raise ValueError("invalid hosts array")
        elif pos >= len(text) or text[pos] != "]":
            raise ValueError("invalid hosts array")
    if pos >= len(text) or whitespace(pos + 1) != len(text):
        raise ValueError("invalid hosts array")


# Cap work per array as well as output size. Very large arrays have an unknown
# count; the first few targets may still be useful to identify the request.
_HISTORY_ARRAY_CHARS = 8192
# Full-value searches and round scans may handle normal /112-sized rounds, but
# never pull unbounded legacy/corrupt JSON from SQLite into the web worker.
_HISTORY_SEARCH_CHARS = 8 * 1024 * 1024
_HISTORY_ROUND_CHARS = 8 * 1024 * 1024
_HISTORY_SORT_WORK_CHARS = 16 * 1024 * 1024
_HISTORY_PREVIEW_ITEMS = 3
_HISTORY_PREVIEW_CHARS = 80


def _request_array_summary(text: str, *, ports: bool = False, preview: bool = True) -> Tuple[list, Optional[int]]:
    if not isinstance(text, str):
        return [], None
    large = len(text) > _HISTORY_ARRAY_CHARS
    valid = (lambda value: type(value) is int and 1 <= value <= 65535) if ports else (
        lambda value: isinstance(value, str))
    try:
        if large:
            if not preview:
                return [], None
            decoder = json.JSONDecoder()
            remainder = text.lstrip()
            if not remainder.startswith("["):
                return [], None
            remainder = remainder[1:]
            values = []
            for index in range(_HISTORY_PREVIEW_ITEMS):
                remainder = remainder.lstrip()
                if index:
                    if not remainder.startswith(","):
                        return [], None
                    remainder = remainder[1:].lstrip()
                value, end = decoder.raw_decode(remainder)
                if not valid(value):
                    return [], None
                values.append(value)
                remainder = remainder[end:]
            if not remainder.lstrip(" \t\r\n").startswith((",", "]")):
                return [], None
            count = None
        else:
            values = json.loads(text)
            if not isinstance(values, list) or not all(valid(value) for value in values):
                return [], None
            count = len(values)
        if not preview:
            return [], count
        if ports:
            return values[:_HISTORY_PREVIEW_ITEMS], count
        return [value if len(value) <= _HISTORY_PREVIEW_CHARS else value[:_HISTORY_PREVIEW_CHARS - 1] + "…"
                for value in values[:_HISTORY_PREVIEW_ITEMS]], count
    except (ValueError, TypeError, RecursionError):
        return [], None


def _history_integer(value: Any, minimum: int = 1) -> bool:
    """An integer SQLite can bind, excluding booleans."""
    return type(value) is int and minimum <= value <= 2**63 - 1


def _history_timestamp(value: Any) -> bool:
    return (type(value) is int and -(2**63) <= value <= 2**63 - 1 or
            type(value) is float and math.isfinite(value))


class PingStore:
    """
    An open history file. ``open`` makes one; ``close`` (or leaving a ``with`` block) ends it.

    Every method is one short transaction, so nothing stays open between calls: a long read would keep
    the ``-wal`` file growing. A reader's writer methods raise ``StoreError("cannot write ...: opened
    read-only")``.
    """

    def __init__(self, path: Path, connection: "sqlite3.Connection", *, write: bool) -> None:
        from cn_tool.utils.ping_extra import HistoryExtra
        self.path = path
        self._connection = connection
        self._write = write
        self._snapshot = False
        self.extra = HistoryExtra(path, write=write)  # the file beside it, opened on first use (D-201, D-202)

    # --- opening and closing -----------------------------------------------------------------

    @classmethod
    def open(cls, path: Path, *, write: bool, create: bool = True) -> Optional["PingStore"]:
        """
        Open the history at ``path``, as a writer or a reader.

        A reader of a missing file gets ``None`` ("nothing recorded"): ``connect()`` would create it. So does a
        writer that passed ``create=False`` (``--delete``, ``--clear``: they never make a history), which opens the
        file read-write by a ``mode=rw`` URI, so one removed after the check is not created again, and which
        refuses an empty database instead of writing a schema into it. Otherwise a writer creates missing
        parent directories, and the schema in an empty database.

        @raise StoreError: the file cannot be opened, is not a cn ping history (a text file, another
            program's database), or was written by a newer cn; or this Python has no ``sqlite3``.
        """
        path = Path(path)
        existing_only = not write or not create
        if existing_only and not _exists(path):
            return None
        sqlite3 = _sqlite3()
        verb = "write" if write else "read"
        if write and create:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as error:
                raise StoreError(f"cannot write {path}: {error.strerror or error}") from error
        # Opened as it is, so a history removed since the check above is never created again.
        uri = None if write and create else _uri(path, "rw") if write else _reader_uri(path)
        try:
            with _reported(verb, path):
                connection = sqlite3.connect(uri or str(path), timeout=_BUSY_TIMEOUT, isolation_level=None,
                                             uri=uri is not None)
        except StoreError:
            if existing_only and not _exists(path):
                return None
            raise
        store = cls(path, connection, write=write)
        try:
            with _reported(verb, path):
                connection.execute("PRAGMA foreign_keys = ON")  # off by default: the cascades need it
            store._check_schema(create=create)
            if write:  # only once the file is known to be ours: the journal mode is stored in the file
                with _reported(verb, path):
                    connection.execute("PRAGMA journal_mode = WAL").fetchone()
        except BaseException:
            connection.close()
            raise
        return store

    def close(self) -> None:
        """Close the connection, and the extra file's; closing twice is harmless."""
        self.extra.close()
        self._connection.close()

    def __enter__(self) -> "PingStore":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        """
        One read transaction around several reads (re-entrant): in WAL they all see the history as it was at the
        first of them, whatever another process commits or prunes meanwhile, so the starts the spacing is taken from
        and the rounds read with it are one history. Short: an open read holds the checkpoint back.
        """
        if self._snapshot:
            yield
            return
        with self._transaction(write=False):
            self._snapshot = True
            try:
                yield
            finally:
                self._snapshot = False

    @contextmanager
    def _transaction(self, *, write: bool) -> Iterator["sqlite3.Connection"]:
        """One explicit transaction: ``BEGIN IMMEDIATE`` for a write, ``BEGIN`` for a read; rolled back on error. A read
        inside a ``snapshot`` is part of it."""
        if write and not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        connection = self._connection
        if self._snapshot and not write:
            with _reported("read", self.path):
                yield connection
            return
        with _reported("write" if write else "read", self.path):
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield connection
                connection.execute("COMMIT")
            except BaseException:
                connection.rollback()  # a no-op when SQLite has already rolled back
                raise

    def _check_schema(self, *, create: bool = True) -> None:
        """A writer creates the schema in an empty database (unless it must not create anything); anything but a cn
        store of this version is refused."""
        with self._transaction(write=self._write) as connection:
            tables = {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not tables and self._write and create:
                for statement in _SCHEMA:
                    connection.execute(statement)
                connection.execute("INSERT INTO meta (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
                return
            row = None
            if "meta" in tables:
                row = connection.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            try:
                version = int(row[0]) if row is not None else None
            except (TypeError, ValueError):
                version = None
            if version is not None and version > SCHEMA_VERSION:
                raise StoreError(f"{self.path} was written by a newer cn (schema {version})")
            if version != SCHEMA_VERSION:
                raise StoreError(f"{self.path} is not a cn ping history")

    # --- writer --------------------------------------------------------------------------------

    def ensure_request(self, key: str, targets: Sequence[str], tcp_ports: Sequence[int], hosts: Sequence[str]) -> int:
        """The id of the request ``key``: inserted, or the existing row returned unchanged."""
        with self._transaction(write=True) as connection:
            return _request_id(connection, key, targets, tcp_ports, hosts)

    def start_run(
        self,
        run_id: str,
        request_id: int,
        *,
        source: Optional[str],
        started: float,
        interval: Optional[float],
        until: Optional[float],
        host: str,
        pid: int,
        heartbeat: Optional[float] = None,
    ) -> None:
        """Insert the run, ``running``, before its first round; its first heartbeat is ``heartbeat`` (the wall clock
        when the row is written, which a slow start can put well after ``started``), else ``started``."""
        with self._transaction(write=True) as connection:
            _insert_run(connection, run_id, request_id, source=source, started=started, interval=interval, until=until,
                        host=host, pid=pid, heartbeat=heartbeat)

    def begin_run(
        self,
        key: str,
        targets: Sequence[str],
        tcp_ports: Sequence[int],
        hosts: Sequence[str],
        run_id: str,
        **run: Any,
    ) -> int:
        """``ensure_request`` and ``start_run`` (``run`` is its keywords) in one transaction, and the request's id: a
        prune in another process never finds the request between the two, without a run, and deletes it."""
        with self._transaction(write=True) as connection:
            request_id = _request_id(connection, key, targets, tcp_ports, hosts)
            _insert_run(connection, run_id, request_id, **run)
            return request_id

    def admit_run(
        self, key: str, targets: Sequence[str], tcp_ports: Sequence[int], hosts: Sequence[str], run_id: str,
        *, going_on: Callable[[RunInfo], bool], **run: Any,
    ) -> int:
        """Atomically admit a run unless an existing running row is still live.

        The caller supplies the existing host/PID/heartbeat predicate; it is evaluated under the writer lock.
        Lost rows are preserved, and a refusal rolls back the whole transaction.
        """
        with self._transaction(write=True) as connection:
            request_id = _request_id(connection, key, targets, tcp_ports, hosts)
            for existing in _run_infos(connection, request_id, running=True):
                if going_on(existing):
                    raise AlreadyRunning(existing)
            _insert_run(connection, run_id, request_id, **run)
            return request_id

    def heartbeat(self, run_id: str, now: float, *, round_seconds: Optional[float] = None) -> None:
        """Refresh the run's heartbeat (after every batch), and its last round's length when one ended."""
        with self._transaction(write=True) as connection:
            if round_seconds is None:
                cursor = connection.execute("UPDATE run SET heartbeat = ? WHERE id = ?", (now, run_id))
            else:
                cursor = connection.execute(
                    "UPDATE run SET heartbeat = ?, round_seconds = ? WHERE id = ?", (now, round_seconds, run_id)
                )
            self._require_run(cursor, run_id)

    def record_round(self, run_id: str, started: float, observations: str, rows: Iterable[ResultRow]) -> int:
        """
        Store a finished round in one transaction: a follower never sees half of it. ``rows`` are the
        hosts it saw (``answered`` is their number). Returns the round's id, never reused.
        """
        rows = list(rows)
        with self._transaction(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO round (run_id, started, observations, answered) VALUES (?, ?, ?, ?)",
                (run_id, started, observations, len(rows)),
            )
            round_id = int(cursor.lastrowid)
            connection.executemany(
                "INSERT INTO result (round_id, host, address, t, result, tcp) VALUES (?, ?, ?, ?, ?, ?)",
                [(round_id, row.host, row.address, row.t, row.result, _dump_tcp(row.tcp)) for row in rows],
            )
        return round_id

    def end_run(self, run_id: str, *, ended: float, status: str) -> None:
        """
        Write the run's end and final status.

        @raise ValueError: ``status`` is not ``finished``, ``stopped`` or ``failed``.
        """
        if status not in _FINAL_STATUSES:
            raise ValueError(f"a run ends finished, stopped or failed, not {status!r}")
        with self._transaction(write=True) as connection:
            cursor = connection.execute("UPDATE run SET ended = ?, status = ? WHERE id = ?", (ended, status, run_id))
            self._require_run(cursor, run_id)

    def record_names(self, run_id: str, round_id: int, names: Dict[str, Tuple[str, str]],
                     view: Optional[str] = None) -> None:
        """
        Write the Infoblox names and descriptions, ``{address: (name, description)}``, that changed in run ``run_id``
        since its last round, from its round ``round_id`` on (ledger D-202): to the extra file (``ping_extra``), in a
        short transaction of its own, after the round committed. The history is not touched, so its write lock is held
        no longer for names; a crash between the two leaves that round without the changed names (a dash), and the
        caller, which keeps what it wrote, passes them again with the next round when this write fails. A view, if
        given, is stored in that same transaction ('' every view).
        """
        if not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        self.extra.record_names(run_id, round_id, names, view=view)

    def record_late_names(self, run_id: str, names: Dict[str, Tuple[str, str]], *, rounds: int,
                          view: Optional[str] = None) -> bool:
        """Record the first lookup when it finishes after the run. The live round count must match the history.

        Take the history write lock before the extra file so a deletion cannot get between the check and the write.
        Cleanup reads the extra file before checking the history, in separate transactions. A recorded name or view
        from the run's own writer takes precedence over late results.
        """
        if not names and view is None:
            return False
        with self._transaction(write=True) as connection:
            first, count = connection.execute(
                "SELECT MIN(round.id), COUNT(*) FROM run JOIN round ON round.run_id = run.id"
                " WHERE run.id = ? AND run.status != 'running'", (run_id,)).fetchone()
            if first is None or count != rounds or self.extra.has_run_recording(run_id):
                return False
            self.extra.record_names(run_id, first, names, view=view)
        return True

    def save_descriptions(self, found: Dict[str, Optional[str]], fetched: float) -> int:
        """
        Write the description of each request whose key is in ``found`` (``None`` or "" deletes it) to the extra file
        (``ping_extra``, ledger D-201), in one short transaction there, which creates the file the first time; the
        history is only read. A key no request has any more is left out. Returns the number of requests written.
        """
        if not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        live = self._present("SELECT key FROM request WHERE key IN ({})", list(found))
        wanted = {key: text for key, text in found.items() if key in live}
        self.extra.save_descriptions(wanted, fetched)
        return len(wanted)

    def prune(self, now: float, days: int) -> int:
        """
        In one transaction, delete the rounds started more than ``days`` days before ``now`` (their
        result rows go by cascade), then the runs left without rounds, then the requests left without
        runs. Returns the number of rounds deleted.

        A run left without rounds goes when it is not ``running``, or when it still says ``running``
        but its heartbeat is older than the cut-off (at least one day) and than ``GAP_FACTOR`` of its
        intervals: a run that was killed never wrote its end, while a live one every two days writes
        no heartbeat between its rounds and keeps its row (and its request) for the next.

        Then, in transactions of their own, ``sweep_extra`` frees what the extra file keeps about the requests and runs
        that are gone, by this prune or by another program; a failure there is left to the next prune or sweep.
        """
        with self._transaction(write=True) as connection:
            deleted = connection.execute("DELETE FROM round WHERE started < ?", (now - days * _DAY,)).rowcount
            connection.execute(
                "DELETE FROM run WHERE (status != 'running' OR (heartbeat < ? AND heartbeat + ? * COALESCE(interval, 0) < ?))"
                " AND NOT EXISTS (SELECT 1 FROM round WHERE round.run_id = run.id)",
                (now - max(days, 1) * _DAY, GAP_FACTOR, now),
            )
            connection.execute(
                "DELETE FROM request WHERE NOT EXISTS (SELECT 1 FROM run WHERE run.request_id = request.id)"
            )
        with suppress(StoreError):  # nobody sees a row whose request or run is gone
            self.sweep_extra()
        return int(deleted)

    def delete(
        self, keys: Optional[Sequence[str]], *, going_on: Callable[[RunInfo], bool], guard_all: bool = False,
    ) -> Deletion:
        """
        Delete the requests whose keys are ``keys`` (``None``: every one) with their runs, in one short transaction.

        Only the ``run`` and ``request`` rows go: the rounds and their results stay, owned by no run, and every read
        reaches a round through its run, so the request is gone, whole, at the commit, for every reader (cn 0.8.0's
        too). ``sweep`` frees the rounds after. Deleting them here, under one lock, took 9 to 16 s for 4.3 million result
        rows, and another run waits 10 s for the lock at most. The cascades would delete them, so foreign keys are off
        for this transaction (SQLite ignores the pragma inside one), and on again after, whatever happens.

        ``going_on`` is asked about every row of the requests that says ``running``, inside the lock: when it accepts
        one, nothing is deleted and ``Deletion.going_on`` has those runs. With ``guard_all``, every
        selected run is checked and invalid or absent parent request keys are refused.
        """
        where, params = ("", ()) if keys is None else (f"WHERE request.key IN ({', '.join('?' * len(keys))})", tuple(keys))
        return self._delete_requests(where, params, going_on, guard_all=guard_all)

    def delete_targets(self, request_ids: Sequence[int], *, going_on: Callable[[RunInfo], bool]) -> Deletion:
        """Delete a selection of saved targets together. A missing id or an active run refuses the whole selection."""
        marks = self._deletion_marks(request_ids)
        return self._delete_requests(f"WHERE request.id IN ({marks})", tuple(request_ids), going_on,
                                     guard_all=True, require_all=True)

    def _delete_requests(self, where, params, going_on, *, guard_all, require_all=False):
        if not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        sqlite3 = _sqlite3()
        connection = self._connection
        with _reported("write", self.path):
            connection.execute("PRAGMA foreign_keys = OFF")
        try:
            with self._transaction(write=True):
                infos = _request_infos(connection, where, params)
                if require_all and len(infos) != len(params):
                    return Deletion(())
                if guard_all:
                    rows = connection.execute(
                        f"SELECT {_RUN_COLUMNS}, request.key FROM run LEFT JOIN request ON request.id = run.request_id "
                        f"{where}", params,
                    )
                    guarded = []
                    for row in rows:
                        run, key = RunInfo(*row[:-1]), row[-1]
                        if not isinstance(key, str) or re.fullmatch(r"[0-9a-fA-F]{64}", key) is None:
                            raise StoreError(f"cannot write {self.path}: invalid or missing parent request key")
                        if going_on(run):
                            guarded.append(run)
                    running = tuple(guarded)
                else:
                    running = tuple(run for info in infos for run in info.running if going_on(run))
                if running:
                    return Deletion(tuple(infos), going_on=running)  # nothing was written: the commit is a no-op
                if not where:
                    connection.execute("DELETE FROM run")
                    connection.execute("DELETE FROM request")
                elif infos:
                    marks = ", ".join("?" * len(infos))
                    ids = [info.id for info in infos]
                    connection.execute(f"DELETE FROM run WHERE request_id IN ({marks})", ids)
                    connection.execute(f"DELETE FROM request WHERE id IN ({marks})", ids)
                return Deletion(tuple(infos))
        finally:
            with suppress(sqlite3.Error):  # a closed connection has nothing to restore
                connection.execute("PRAGMA foreign_keys = ON")

    def delete_run(self, run_id: str, request_id: int, *, going_on: Callable[[RunInfo], bool]) -> str:
        """Delete one inactive run and its rounds."""
        return self.delete_runs((run_id,), request_id, going_on=going_on)

    def delete_runs(self, run_ids: Sequence[str], request_id: int, *, going_on: Callable[[RunInfo], bool]) -> str:
        """Delete exactly the selected inactive runs of one request, and remove an empty request."""
        marks = self._deletion_marks(run_ids)
        with self._deletion_transaction() as connection:
            problem = self._guard_deletion(connection, run_ids, request_id, going_on)
            if problem:
                return problem
            connection.execute(
                f"DELETE FROM result WHERE round_id IN (SELECT id FROM round WHERE run_id IN ({marks}))", run_ids,
            )
            connection.execute(f"DELETE FROM round WHERE run_id IN ({marks})", run_ids)
            connection.execute(f"DELETE FROM run WHERE id IN ({marks}) AND request_id = ?", (*run_ids, request_id))
            connection.execute(
                "DELETE FROM request WHERE id = ? AND NOT EXISTS (SELECT 1 FROM run WHERE request_id = ?)",
                (request_id, request_id),
            )
            return "deleted"

    def delete_rounds(self, run_id: str, request_id: int, round_ids: Sequence[int], *,
                      going_on: Callable[[RunInfo], bool]) -> str:
        """Delete exactly the selected rounds of an inactive run, keeping the run and its name history."""
        marks = self._deletion_marks(round_ids)
        with self._deletion_transaction() as connection:
            problem = self._guard_deletion(connection, (run_id,), request_id, going_on)
            if problem:
                return problem
            (count,) = connection.execute(
                f"SELECT COUNT(*) FROM round WHERE run_id = ? AND id IN ({marks})", (run_id, *round_ids),
            ).fetchone()
            if count != len(round_ids):
                return "missing"
            connection.execute(f"DELETE FROM result WHERE round_id IN ({marks})", round_ids)
            connection.execute(f"DELETE FROM round WHERE run_id = ? AND id IN ({marks})", (run_id, *round_ids))
            # Recorded names and views are effective from a round's id. A remaining round can still depend on a
            # change recorded at a deleted round, just as it can after pruning.
            return "deleted"

    @staticmethod
    def _deletion_marks(ids: Sequence[Any]) -> str:
        if not 1 <= len(ids) <= MAX_HISTORY_DELETE or len(set(ids)) != len(ids):
            raise ValueError("invalid history deletion selection")
        return ", ".join("?" * len(ids))

    def _guard_deletion(self, connection, run_ids, request_id, going_on):
        marks = ", ".join("?" * len(run_ids))
        rows = connection.execute(
            f"SELECT {_RUN_COLUMNS}, request.key FROM run LEFT JOIN request ON request.id = run.request_id "
            f"WHERE run.request_id = ? AND run.id IN ({marks})", (request_id, *run_ids),
        ).fetchall()
        if len(rows) != len(run_ids):
            return "missing"
        for row in rows:
            run, key = RunInfo(*row[:-1]), row[-1]
            if not isinstance(key, str) or re.fullmatch(r"[0-9a-fA-F]{64}", key) is None:
                raise StoreError(f"cannot write {self.path}: invalid or missing parent request key")
            if going_on(run):
                return "running"
        return None

    @contextmanager
    def _deletion_transaction(self) -> Iterator["sqlite3.Connection"]:
        """Check and delete a bounded selection under the same writer lock."""
        if not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        sqlite3 = _sqlite3()
        connection = self._connection
        with _reported("write", self.path):
            connection.execute("PRAGMA foreign_keys = OFF")
        timed_out = False
        try:
            with self._transaction(write=True):
                deadline = time.monotonic() + _DELETE_LOCK_SECONDS
                def check_deadline() -> int:
                    nonlocal timed_out
                    timed_out = time.monotonic() >= deadline
                    return int(timed_out)
                connection.set_progress_handler(check_deadline, _DELETE_PROGRESS_OPCODES)
                yield connection
        except StoreError as error:
            if timed_out:
                raise DeletionTimedOut(
                    "history deletion exceeded its safe database lock time; nothing was deleted"
                ) from error
            raise
        finally:
            connection.set_progress_handler(None, 0)
            with suppress(sqlite3.Error):
                connection.execute("PRAGMA foreign_keys = ON")

    def sweep(self, *, vacuum: bool = False) -> int:
        """
        Free the rounds no run owns (what ``delete`` leaves), with their results, in batches of at most
        ``_SWEEP_RESULTS`` result rows: each batch is one short transaction, and the sweep waits ``_SWEEP_PAUSE``
        between two of them, with nothing held, so a run that records meanwhile gets the lock. Returns the number of
        rounds freed.

        Ownership is read again under each batch's lock. Only ``delete`` makes such rounds, so a sweep that ends early
        (Ctrl+C, a crash) leaves rounds nobody sees, and the next one frees them. ``vacuum`` (after ``--clear``, which
        leaves the file empty) also rewrites the file, under the write lock: it never follows a ``--delete``, whose
        freed pages the next rounds reuse. The counters (``sqlite_sequence``) are kept, so a round id is never given
        twice. Then ``sweep_extra`` frees what the extra file keeps about what was deleted (after Delete all: all of it,
        and ``vacuum`` rewrites that file too).
        """
        if not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        freed, last = 0, 0
        cut = self._orphans(last)
        while cut is not None:
            freed += self._free(last, cut)
            last, cut = cut, self._orphans(cut)
            if cut is not None:
                time.sleep(_SWEEP_PAUSE)
        if vacuum:
            with _reported("write", self.path):
                self._connection.execute("VACUUM")
        self.sweep_extra()
        if vacuum:
            self.extra.vacuum()
        return freed

    def sweep_extra(self) -> int:
        """
        Free what the extra file (``ping_extra``) keeps about requests and runs the history no longer has: what this
        cn's deletions and prunes leave there, and cn-mon's and earlier cn's, which do not know the file. Run by
        ``sweep`` and after ``prune``; returns the number of rows freed, in ``HistoryExtra.forget``'s batches.

        The extra file is read first, then the history: a row is written there only once its run or request is in the
        history, and a run id is never given twice, so a run found missing is gone for good. A description goes only
        as it was fetched when it was read, so one saved again meanwhile, for a target added again, stays.
        """
        if not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        runs, keys = self.extra.held()
        if not runs and not keys:
            return 0
        live_runs = self._present("SELECT id FROM run WHERE id IN ({})", runs)
        live_keys = self._present("SELECT key FROM request WHERE key IN ({})", list(keys))
        return self.extra.forget([run for run in runs if run not in live_runs],
                                 {key: fetched for key, fetched in keys.items() if key not in live_keys})

    def _present(self, query: str, values: Sequence[Any]) -> set:
        """Which of ``values`` ``query`` (``... IN ({})``) finds in the history, in one read, 500 at a time."""
        found: set = set()
        with self._transaction(write=False) as connection:
            for start in range(0, len(values), 500):
                chunk = values[start:start + 500]
                found.update(value for (value,) in connection.execute(query.format(", ".join("?" * len(chunk))), chunk))
        return found

    def has_leftovers(self) -> bool:
        """Whether rounds no run owns are left: what a delete whose sweep was interrupted (Ctrl+C, a crash) leaves,
        which no reader sees. A read, for any connection."""
        return self._orphans(0) is not None

    def _orphans(self, last: int) -> Optional[int]:
        """The id that ends the next batch of rounds no run owns after ``last``, where their result rows reach
        ``_SWEEP_RESULTS`` (or the last one found), None when there are none. A read: it never blocks a WAL writer."""
        with self._transaction(write=False) as connection:
            found = connection.execute(
                f"SELECT id, answered FROM round WHERE id > ? AND {_UNOWNED} ORDER BY id LIMIT ?", (last, _SWEEP_BATCH)
            ).fetchall()
        cut, results = None, 0
        for round_id, answered in found:
            cut, results = round_id, results + answered
            if results >= _SWEEP_RESULTS:
                break
        return cut

    def _free(self, last: int, cut: int) -> int:
        """Delete the unowned rounds with an id in (``last``, ``cut``], their results first, in one transaction."""
        with self._transaction(write=True) as connection:
            connection.execute(
                f"DELETE FROM result WHERE round_id IN (SELECT id FROM round WHERE id > ? AND id <= ? AND {_UNOWNED})",
                (last, cut),
            )
            return int(connection.execute(
                f"DELETE FROM round WHERE id > ? AND id <= ? AND {_UNOWNED}", (last, cut)
            ).rowcount)

    def _require_run(self, cursor: "sqlite3.Cursor", run_id: str) -> None:
        if cursor.rowcount == 0:
            raise StoreError(f"cannot write {self.path}: no run {run_id}")

    # --- reader ----------------------------------------------------------------------------------

    def sorted_history_page(self, kind, parent, *, sort, descending, filter_field, filter_text='',
                            limit=50, after=None, transform=None, tallies=None):
        """Return a bounded page over saved requests or runs, expiring cursors on changes.

        A request also has its ``description`` and the counts of ``tallies`` (``ping_tally.TallyCache.tallies``, read
        in the same snapshot): ``rounds``, ``last_round``, ``answered``, ``quiet`` and ``unseen``, each None when
        unknown (ledger D-201). ``rounds`` is 0 for a request ``tallies`` has no round of (none is kept), and None
        where the other counts are, or without ``tallies``."""
        import functools
        import hashlib
        import heapq

        fields = {'requests': REQUEST_FIELDS, 'runs': ('started', 'status', 'rounds', 'interval')}
        if (kind not in fields or sort not in ('', *fields[kind]) or filter_field not in (*fields[kind], ANY_FIELD) or
                type(descending) is not bool or not isinstance(filter_text, str) or len(filter_text) > 256 or
                type(limit) is not int or not 1 <= limit <= 100 or
                (kind == 'requests' and parent is not None) or
                (kind == 'runs' and not _history_integer(parent)) or
                (after is not None and (not isinstance(after, (list, tuple)) or len(after) != 2 or
                 (not _history_integer(after[0]) if kind == 'requests' else not isinstance(after[0], str)) or
                 not isinstance(after[1], str) or not re.fullmatch(r'[0-9a-f]{64}', after[1])))):
            raise ValueError('invalid sorted history request')
        with self._transaction(write=False) as connection:
            if kind == 'runs' and not connection.execute('SELECT 1 FROM request WHERE id = ?', (parent,)).fetchone():
                raise HistoryExpired()
            pattern = filter_text.casefold()
            # The ``any`` filter looks at what fits: a request's targets or ports that are too large to read (or that
            # would pass the work limit) are searched by their preview, so one large saved target never makes every
            # filter of the list fail (a sort, or a filter on that one column, still refuses a value too large to read).
            any_filter = bool(filter_text) and filter_field == ANY_FIELD
            described = self.extra.descriptions() if kind == 'requests' else {}  # by key, from the extra file
            def rows():
                if kind == 'requests':
                    needed = {field for field in ('targets', 'ports') if sort == field or (filter_text and filter_field == field)}
                    read = needed | ({'targets', 'ports'} if any_filter else set())
                    query = connection.execute(
                        'SELECT id, substr(key, 1, 65), substr(targets, 1, ?), substr(tcp_ports, 1, ?), length(hosts),'
                        ' CASE WHEN ? THEN substr(targets, 1, ?) END, CASE WHEN ? THEN substr(tcp_ports, 1, ?) END'
                        ' FROM request ORDER BY id',
                        (_HISTORY_ARRAY_CHARS + 1, _HISTORY_ARRAY_CHARS + 1) + tuple(value for field in ('targets', 'ports')
                            for value in (field in read, _HISTORY_SEARCH_CHARS + 1)))
                    sort_work = filter_work = 0
                    for request_id, key, targets, ports, hosts_length, full_targets, full_ports in query:
                        loaded = dict(targets=full_targets, ports=full_ports)
                        for name, data in loaded.items():
                            if not isinstance(data, (str, bytes)):
                                continue
                            if name in needed:
                                sort_work += len(data)
                                if sort_work > _HISTORY_SORT_WORK_CHARS or len(data) > _HISTORY_SEARCH_CHARS:
                                    raise HistoryTooLarge()
                            elif len(data) > _HISTORY_SEARCH_CHARS or filter_work + len(data) > _HISTORY_SORT_WORK_CHARS:
                                loaded[name] = None  # ``any``: searched by its preview only
                            else:
                                filter_work += len(data)
                        full_targets, full_ports = loaded['targets'], loaded['ports']
                        targets_preview, target_count = _request_array_summary(targets)
                        ports_preview, port_count = _request_array_summary(ports, ports=True)
                        host_count = None
                        if isinstance(hosts_length, int):
                            host_too_large = (hosts_length > _HISTORY_ROUND_CHARS or
                                              sort_work + hosts_length > _HISTORY_SORT_WORK_CHARS)
                            if host_too_large and (sort == 'hosts' or (filter_text and filter_field == 'hosts')):
                                raise HistoryTooLarge()
                            if not host_too_large:
                                sort_work += hosts_length
                                hosts = connection.execute('SELECT hosts FROM request WHERE id = ?', (request_id,)).fetchone()[0]
                                try:
                                    host_count = sum(1 for _ in _host_names(hosts))
                                except (ValueError, TypeError, RecursionError):
                                    pass
                        item = dict(id=request_id, key=key if isinstance(key, str) and len(key) <= 64 else '',
                                    targets_preview=targets_preview, ports_preview=ports_preview,
                                    target_count=target_count, port_count=port_count, host_count=host_count)
                        tally = (tallies or {}).get(request_id)
                        if tally is not None and host_count is not None and tally.hosts != host_count:
                            tally = None  # rounds of another length than the host list: no count is true
                        # Rounds: the tallies have every request with a round kept, so one they lack has none
                        rounds = (tally.rounds if tally is not None else
                                  0 if tallies is not None and request_id not in tallies else None)
                        item.update(description=described.get(key), rounds=rounds,
                                    last_round=tally and tally.last_round, answered=tally and tally.answered,
                                    quiet=tally and tally.quiet, unseen=tally and tally.unseen)
                        target_values = tuple(targets_preview) if target_count is not None else None
                        if isinstance(full_targets, str):
                            try:
                                target_values = tuple(_host_names(full_targets))
                            except ValueError:
                                target_values = None
                        port_values = tuple(ports_preview) if port_count is not None else None
                        if isinstance(full_ports, str):
                            try:
                                decoded = json.loads(full_ports)
                                if not isinstance(decoded, list) or any(type(port) is not int or not 1 <= port <= 65535 for port in decoded):
                                    raise ValueError('invalid ports')
                                port_values = tuple(decoded)
                            except (ValueError, TypeError, RecursionError):
                                port_values = None
                        values = dict(targets=target_values, ports=port_values, hosts=host_count,
                                      **{name: item[name] for name in REQUEST_FIELDS[3:]})
                        if any_filter:
                            # decided here, request by request: only what a sort needs stays in memory afterwards
                            hit = filter_matches(ANY_FIELD, pattern, lambda name: display(values[name], name, item), fields[kind])
                            values = dict(
                                targets=target_values if sort == 'targets' else tuple(targets_preview) if target_count is not None else None,
                                ports=port_values if sort == 'ports' else tuple(ports_preview) if port_count is not None else None,
                                hosts=host_count, _hit=hit, **{name: item[name] for name in REQUEST_FIELDS[3:]})
                        yield item, values
                else:
                    query = connection.execute(f'SELECT {_RUN_COLUMNS} FROM run WHERE run.request_id = ? ORDER BY run.started, run.id', (parent,))
                    for row in query:
                        item = dict(zip(RunInfo.__dataclass_fields__, row))
                        if transform is not None:
                            item = transform(item)
                        yield item, {key: item[key] for key in fields[kind]}
            def display(value, field, item):
                if kind == 'requests' and field == 'hosts' and item['host_count'] is None:
                    return 'unavailable'
                if kind == 'requests' and field in REQUEST_FIELDS[3:]:  # what the list shows; nothing for unknown
                    return '' if value is None else _utc(value) if field == 'last_round' else str(value)
                if kind == 'requests' and field in ('targets', 'ports'):
                    count = item['target_count' if field == 'targets' else 'port_count']
                    preview = item['targets_preview' if field == 'targets' else 'ports_preview']
                    if value is None:
                        return (', '.join(str(part) for part in preview) + ' (total unavailable)') if preview else 'unavailable'
                    text = ', '.join(str(part) for part in value) if value else 'None'
                    return text + (' (total unavailable)' if count is None and preview else '')
                if value is None:
                    return 'One round' if field == 'interval' else 'unavailable' if kind == 'requests' else ''
                if field == 'started':
                    return _utc(value)
                if field == 'interval':
                    return f'{value:g}s'
                return str(value)
            def key(pair):
                item, values = pair
                return values[sort] if sort else ((item['started'], item['id']) if kind == 'runs' else item['id'])
            def compare(left, right):
                a, b = key(left), key(right)
                if (a is None) != (b is None):
                    return 1 if a is None else -1
                if isinstance(a, str):
                    a, b = a.casefold(), b.casefold()
                elif kind == 'requests' and sort == 'targets' and a is not None:
                    a, b = tuple(part.casefold() for part in a), tuple(part.casefold() for part in b)
                order = 0 if a is None else (a > b) - (a < b)
                if descending:
                    order = -order
                left_tie = (left[0]['started'], left[0]['id']) if kind == 'runs' else left[0]['id']
                right_tie = (right[0]['started'], right[0]['id']) if kind == 'runs' else right[0]['id']
                return order or ((left_tie > right_tie) - (left_tie < right_tie))
            digest = hashlib.sha256()
            anchor = None
            for item, values in rows():
                digest.update(json.dumps([item, values], ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii'))
                if after is not None and item['id'] == after[0]:
                    anchor = (item, values)
            signature = digest.hexdigest()
            if after is not None and (anchor is None or after[1] != signature):
                raise HistoryExpired()
            total = 0
            def selected():
                nonlocal total
                for pair in rows():
                    hit = pair[1].get('_hit')
                    if hit is None:
                        hit = filter_matches(filter_field, pattern, lambda name: display(pair[1][name], name, pair[0]),
                                             fields[kind])
                    if not hit:
                        continue
                    total += 1
                    if anchor is None or compare(pair, anchor) > 0:
                        yield pair
            items = heapq.nsmallest(limit + 1, selected(), key=functools.cmp_to_key(compare))
            cursor = (items[limit - 1][0]['id'], signature) if len(items) > limit else None
            return dict(items=[item for item, _ in items[:limit]], next_cursor=cursor, total=total)

    def sorted_round_hosts(self, round_id, *, sort, descending, group='all', filter_field='host',
                           filter_text='', limit=50, after=None, names=None):
        """Scan a round with bounded page memory; a changed source invalidates continuation.

        ``names`` (ledger D-202) gives each host the Infoblox ``name`` and ``description`` of its address (or of the
        host, when it is an address and the round has none): ``'recorded'``, what the round's run recorded as of this
        round, read from the extra file (``HistoryExtra.names``); or a function ``names(address)`` answering ``(name,
        description)`` or None (the session's, for the current names). Both columns sort, with the hosts without one
        last, and filter, and the page adds ``names``: ``{'addresses', 'known', 'described'}``, the round's distinct
        addresses and how many of them have a name and a description, and the recorded view when one was chosen."""
        import functools
        import hashlib
        import heapq
        import ipaddress

        from cn_tool.utils.ping_extra import address_key

        fields = ('host', 'status', 'address', 'result') + (('name', 'description') if names is not None else ())
        if (not _history_integer(round_id) or sort not in ('', *fields) or type(descending) is not bool or
                not (names is None or names == 'recorded' or callable(names)) or
                group not in ('all', 'answered', 'no_response', 'problem', 'other') or
                filter_field not in (*fields, ANY_FIELD) or not isinstance(filter_text, str) or len(filter_text) > 256 or
                type(limit) is not int or not 1 <= limit <= SORTED_PAGE_MAX or
                (after is not None and (not isinstance(after, (list, tuple)) or len(after) != 2 or
                 not _history_integer(after[0], 0) or not isinstance(after[1], str) or
                 not re.fullmatch(r'[0-9a-f]{64}', after[1])))):
            raise ValueError('invalid sorted history request')
        with self._transaction(write=False) as connection:
            found = connection.execute(
                "SELECT substr(request.hosts, 1, ?), substr(round.observations, 1, ?), round.run_id"
                " FROM round JOIN run ON run.id = round.run_id"
                " JOIN request ON request.id = run.request_id WHERE round.id = ?",
                (_HISTORY_ROUND_CHARS + 1, _HISTORY_ROUND_CHARS + 1, round_id)
            ).fetchone()
            if found is None:
                raise HistoryExpired()
            hosts, observations, run_id = found
            known = None  # address -> (name, description) or None
            view = None
            if names == 'recorded':
                recorded, view = self.extra.names_with_view(run_id, round_id) if isinstance(run_id, str) else ({}, None)
                known = recorded.get
            elif names is not None:
                known = names
                if isinstance(run_id, str):
                    view = self.extra.run_view(run_id, round_id)
            keys = {}  # the address of a host's names, once each
            if not isinstance(hosts, str) or not isinstance(observations, str):
                raise StoreError(f'cannot read {self.path}: invalid round arrays')
            if len(hosts) > _HISTORY_ROUND_CHARS or len(observations) > _HISTORY_ROUND_CHARS:
                raise HistoryTooLarge()
            def rows():
                try:
                    for index, host in enumerate(_host_names(hosts)):
                        detail = connection.execute(
                            'SELECT substr(address, 1, ?), substr(result, 1, ?) FROM result WHERE round_id = ? AND host = ?',
                            (_HISTORY_ARRAY_CHARS + 1, _HISTORY_ARRAY_CHARS + 1, round_id, host)).fetchone()
                        if detail and any(isinstance(part, (str, bytes)) and len(part) > _HISTORY_ARRAY_CHARS for part in detail):
                            raise HistoryTooLarge()
                        row = dict(index=index, host=host, observation=observations[index:index + 1],
                                   address=detail[0] if detail else None, result=detail[1] if detail else None)
                        if known is not None:
                            text = row['address'] or host
                            if text not in keys:
                                keys[text] = address_key(text)
                            cells = known(keys[text]) if keys[text] is not None else None
                            row['name'], row['description'] = (str(cells[0]), str(cells[1])) if cells else ('', '')
                        yield row
                except (TypeError, ValueError) as error:
                    raise StoreError(f'cannot read {self.path}: invalid hosts array') from error
            def category(row):
                flag = row['observation']
                return ('answered' if flag in ('!', 'R', 'T') else 'no_response' if flag == '.' else
                        'problem' if flag in ('E', '?', 'U') else 'other')
            def value(row, field):
                if field == 'status':
                    return {'!': 'Replied', 'R': 'Rejected', 'T': 'TCP reply', 'U': 'Unreachable',
                            '.': 'No response', 'E': 'Probe error', '?': 'DNS failed'}.get(row['observation'], 'Unknown')
                return row.get(field) or ('—' if field in ('address', 'result') else '')
            def sort_value(row):
                raw = value(row, sort) if sort else row['index']
                if sort in ('host', 'address') and raw:
                    try:
                        address = ipaddress.ip_address(raw)
                        return (0, address.version, int(address))
                    except ValueError:
                        pass
                return (1, str(raw).casefold()) if sort else (0, raw)
            def compare(left, right):
                if sort:
                    lm, rm = (not left.get(sort), not right.get(sort)) if sort in ('address', 'result') else (not value(left, sort), not value(right, sort))
                    if lm != rm:
                        return 1 if lm else -1
                a, b = sort_value(left), sort_value(right)
                ordering = (a > b) - (a < b)
                if descending:
                    ordering = -ordering
                return ordering or ((left['index'] > right['index']) - (left['index'] < right['index']))
            digest = hashlib.sha256()
            if view is not None:
                digest.update(json.dumps(view).encode('ascii'))
            anchor = None
            counts = dict(answered=0, no_response=0, problem=0, other=0)
            named = {}  # the round's addresses: whether each has a name, and a description
            for row in rows():
                digest.update(json.dumps(row, ensure_ascii=True, separators=(',', ':')).encode('ascii'))
                counts[category(row)] += 1
                if after is not None and row['index'] == after[0]:
                    anchor = row
                if known is not None and (key := keys[row['address'] or row['host']]) is not None:
                    named[key] = (bool(row['name']), bool(row['description']))
            signature = digest.hexdigest()
            if after is not None and (anchor is None or after[1] != signature):
                raise HistoryExpired()
            pattern = filter_text.casefold()
            total = 0
            def selected():
                nonlocal total
                for row in rows():
                    if group != 'all' and category(row) != group:
                        continue
                    explanation = {'T': 'Answered on TCP', '?': 'DNS name did not resolve'}.get(row['observation'], '')

                    def shown(name, row=row, explanation=explanation):  # a status is found by its long words too
                        return f'{value(row, name)}\n{explanation}' if name == 'status' else value(row, name)
                    if not filter_matches(filter_field, pattern, shown, fields):
                        continue
                    total += 1
                    if anchor is None or compare(row, anchor) > 0:
                        yield row
            items = heapq.nsmallest(limit + 1, selected(), key=functools.cmp_to_key(compare))
            next_cursor = (items[limit - 1]['index'], signature) if len(items) > limit else None
            page = dict(items=items[:limit], next_cursor=next_cursor, counts=counts, total=total)
            if known is not None:
                page['names'] = dict(addresses=len(named), known=sum(1 for name, _ in named.values() if name),
                                     described=sum(1 for _, text in named.values() if text))
                if view is not None:
                    page['names']['view'] = view
            return page

    def history_page(
        self, kind: str, parent: Any = None, *, after: Any = None, limit: int = 100,
    ) -> Tuple[List[Dict[str, Any]], Any]:
        """A bounded, changing view of requests, runs, rounds, or one round's hosts.

        ``after`` is the last key returned, scoped by the caller to its kind and parent. No transaction or
        snapshot survives the call. A removed parent or cursor raises ``HistoryExpired``.
        """
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("history limit must be between 1 and 100")
        if kind not in ("requests", "runs", "rounds", "hosts", "template"):
            raise ValueError("invalid history kind")
        if (kind == "requests" and parent is not None or
                kind in ("runs", "hosts") and not _history_integer(parent) or
                kind in ("rounds", "template") and (not isinstance(parent, str) or not parent) or
                kind == "template" and (after is not None or limit != 1)):
            raise ValueError("invalid history parent")
        if after is not None:
            valid = (_history_integer(after, 0 if kind == "hosts" else 1)
                     if kind in ("requests", "hosts") else
                     isinstance(after, (tuple, list)) and len(after) == 2
                     and _history_timestamp(after[0])
                     and ((isinstance(after[1], str) and bool(after[1])) if kind == "runs"
                          else _history_integer(after[1])))
            if not valid:
                raise ValueError("invalid history cursor")
        with self._transaction(write=False) as connection:
            if kind == "template":
                row = connection.execute(
                    "SELECT substr(request.targets, 1, 8193), substr(request.tcp_ports, 1, 8193),"
                    " run.interval, run.until, run.started FROM run JOIN request ON request.id = run.request_id"
                    " WHERE run.id = ?", (parent,),
                ).fetchone()
                if row is None:
                    raise HistoryExpired()
                targets_json, ports_json, interval, until, started = row
                try:
                    if not isinstance(targets_json, str) or not isinstance(ports_json, str):
                        raise ValueError("invalid template")
                    if len(targets_json) > 8192 or len(ports_json) > 8192:
                        raise HistoryTooLarge()
                    targets, ports = json.loads(targets_json), json.loads(ports_json)
                    if (not isinstance(targets, list) or not targets or not all(isinstance(t, str) and t.splitlines() == [t] for t in targets) or
                            not isinstance(ports, list) or len(ports) > 5 or
                            any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or
                            len(set(ports)) != len(ports) or
                            (interval is not None and (type(interval) not in (int, float) or
                             not math.isfinite(interval) or
                             not -(2**63) <= interval <= 2**63 - 1))):
                        raise ValueError("invalid template")
                except (ValueError, TypeError, RecursionError) as error:
                    raise StoreError(f"cannot read {self.path}: invalid monitor template") from error
                whole_interval = int(interval) if interval is not None and int(interval) == interval else None
                return [dict(targets=targets, ports=ports, interval=whole_interval,
                             until=until, started=started)], None
            if kind == "requests":
                if after is not None and not connection.execute("SELECT 1 FROM request WHERE id = ?", (after,)).fetchone():
                    raise HistoryExpired()
                rows = connection.execute(
                    "SELECT id, substr(key, 1, 65), substr(targets, 1, ?), substr(tcp_ports, 1, ?), substr(hosts, 1, ?)"
                    " FROM request WHERE id > ? ORDER BY id LIMIT ?",
                    (_HISTORY_ARRAY_CHARS + 1,) * 3 + (after or 0, limit + 1),
                )
                items, keys = [], []
                for request_id, key, targets, ports, hosts in rows:
                    keys.append(request_id)
                    if len(keys) > limit:
                        break
                    targets_preview, target_count = _request_array_summary(targets)
                    ports_preview, port_count = _request_array_summary(ports, ports=True)
                    _, host_count = _request_array_summary(hosts, preview=False)
                    safe_key = key if isinstance(key, str) and len(key) <= 64 else ""
                    items.append(dict(id=request_id, key=safe_key, targets_preview=targets_preview,
                                      ports_preview=ports_preview, target_count=target_count,
                                      port_count=port_count, host_count=host_count))
                if len(keys) > limit:
                    return items, keys[limit - 1]
            elif kind == "runs":
                if not connection.execute("SELECT 1 FROM request WHERE id = ?", (parent,)).fetchone():
                    raise HistoryExpired()
                if after is not None and not connection.execute(
                    "SELECT 1 FROM run WHERE request_id = ? AND started = ? AND id = ?", (parent, *after)
                ).fetchone():
                    raise HistoryExpired()
                where = " AND (run.started > ? OR (run.started = ? AND run.id > ?))" if after else ""
                params = (parent, after[0], after[0], after[1], limit + 1) if after else (parent, limit + 1)
                rows = connection.execute(
                    f"SELECT {_RUN_COLUMNS} FROM run WHERE run.request_id = ?{where}"
                    " ORDER BY run.started, run.id LIMIT ?", params
                ).fetchall()
                items = [dict(zip(RunInfo.__dataclass_fields__, row)) for row in rows]
                keys = [(row[3], row[0]) for row in rows]
            elif kind == "rounds":
                if not connection.execute("SELECT 1 FROM run WHERE id = ?", (parent,)).fetchone():
                    raise HistoryExpired()
                if after is not None and not connection.execute(
                    "SELECT 1 FROM round WHERE run_id = ? AND started = ? AND id = ?", (parent, *after)
                ).fetchone():
                    raise HistoryExpired()
                where = " AND (started > ? OR (started = ? AND id > ?))" if after else ""
                params = (parent, after[0], after[0], after[1], limit + 1) if after else (parent, limit + 1)
                rows = connection.execute(
                    f"SELECT id, started, answered FROM round WHERE run_id = ?{where} ORDER BY started, id LIMIT ?",
                    params,
                ).fetchall()
                items = [dict(id=row[0], started=row[1], answered=row[2]) for row in rows]
                keys = [(row[1], row[0]) for row in rows]
            else:
                found = connection.execute(
                    "SELECT request.hosts, round.observations FROM round JOIN run ON run.id = round.run_id"
                    " JOIN request ON request.id = run.request_id WHERE round.id = ?", (parent,)
                ).fetchone()
                if found is None:
                    raise HistoryExpired()
                selected = []
                anchor_found = after is None
                try:
                    for index, host in enumerate(_host_names(found[0])):
                        if index == after:
                            anchor_found = True
                        if after is None or index > after:
                            selected.append((index, host))
                            if len(selected) == limit + 1:
                                break
                except ValueError as error:
                    raise StoreError(f"cannot read {self.path}: invalid hosts array") from error
                if not anchor_found:
                    raise HistoryExpired()
                details = {}
                if selected:
                    names = [host for _, host in selected]
                    rows = connection.execute(
                        "SELECT host, address, result FROM result WHERE round_id = ?"
                        f" AND host IN ({', '.join('?' * len(names))})", (parent, *names),
                    ).fetchall()
                    details = {host: (address, result) for host, address, result in rows}
                items = [dict(index=index, host=host, observation=found[1][index:index + 1],
                              address=details.get(host, (None, None))[0], result=details.get(host, (None, None))[1])
                         for index, host in selected]
                keys = [index for index, _ in selected]
        return items[:limit], keys[limit - 1] if len(items) > limit else None

    def requests(self) -> List[RequestInfo]:
        """Every request with its counts and newest run, newest activity (last round or newest run start) first."""
        with self._transaction(write=False) as connection:
            return _request_infos(connection, "", ())

    def find(self, prefix: str) -> List[RequestInfo]:
        """
        The requests whose key starts with ``prefix``, case-insensitively, newest activity first.

        @raise ValueError: ``prefix`` is not 4 or more hex digits.
        """
        problem = id_problem(prefix)
        if problem:
            raise ValueError(problem)
        with self._transaction(write=False) as connection:
            return _request_infos(connection, "WHERE lower(substr(key, 1, ?)) = ?", (len(prefix), prefix.lower()))

    def request(self, key: str) -> Optional[RequestInfo]:
        """The request whose key is ``key``, or ``None``."""
        with self._transaction(write=False) as connection:
            found = _request_infos(connection, "WHERE key = ?", (key,))
        return found[0] if found else None

    def request_by_id(self, request_id: int) -> Optional[RequestInfo]:
        """The request whose row id is ``request_id`` (what a web page names it by), or ``None``."""
        with self._transaction(write=False) as connection:
            found = _request_infos(connection, "WHERE id = ?", (request_id,))
        return found[0] if found else None

    def other_ports(self, targets: Sequence[str], key: str) -> List[Tuple[int, ...]]:
        """The TCP ports of every other request (key differs) with exactly these ``targets``, oldest request first."""
        wanted = list(targets)
        with self._transaction(write=False) as connection:
            rows = connection.execute(
                "SELECT targets, tcp_ports FROM request WHERE key != ? ORDER BY id", (key,)
            ).fetchall()
        return [tuple(json.loads(ports)) for stored, ports in rows if json.loads(stored) == wanted]

    def request_targets(self) -> List[Tuple[str, Tuple[str, ...]]]:
        """``(key, targets)`` of every request, oldest first: what a descriptions lookup asks Infoblox about (ledger
        D-201). A request whose targets are too large to read or are not a list of texts is left out."""
        with self._transaction(write=False) as connection:
            rows = connection.execute(
                "SELECT key, CASE WHEN length(targets) <= ? THEN targets END FROM request ORDER BY id",
                (_HISTORY_ARRAY_CHARS,)).fetchall()
        found = []
        for key, targets in rows:
            try:
                values = json.loads(targets) if isinstance(targets, str) else None
            except (ValueError, RecursionError):
                values = None
            if isinstance(key, str) and isinstance(values, list) and all(isinstance(value, str) for value in values):
                found.append((key, tuple(values)))
        return found

    def round_addresses(self, round_id: int) -> Optional[Tuple[List[Tuple[str, bool]], Tuple[str, ...]]]:
        """What a lookup of a saved round's current names asks (ledger D-202): ``(hosts, targets)``, each host of the
        round as ``(its address, or the host when it has none, whether it answered)`` in host order, and the targets of
        its request; None when the round is gone. One short read."""
        with self._transaction(write=False) as connection:
            found = connection.execute(
                "SELECT substr(request.hosts, 1, ?), substr(round.observations, 1, ?),"
                " CASE WHEN length(request.targets) <= ? THEN request.targets END"
                " FROM round JOIN run ON run.id = round.run_id JOIN request ON request.id = run.request_id"
                " WHERE round.id = ?",
                (_HISTORY_ROUND_CHARS + 1, _HISTORY_ROUND_CHARS + 1, _HISTORY_ARRAY_CHARS, round_id)).fetchone()
            if found is None:
                return None
            addresses = dict(connection.execute("SELECT host, address FROM result WHERE round_id = ?", (round_id,)))
        hosts, observations, targets = found
        if (not isinstance(hosts, str) or not isinstance(observations, str) or len(hosts) > _HISTORY_ROUND_CHARS
                or len(observations) > _HISTORY_ROUND_CHARS):
            raise HistoryTooLarge()
        try:
            values = json.loads(targets) if isinstance(targets, str) else []
            pairs = [(str(addresses.get(host) or host), observations[index:index + 1] in ("!", "R", "T"))
                     for index, host in enumerate(_host_names(hosts))]
        except (TypeError, ValueError, RecursionError) as error:
            raise StoreError(f"cannot read {self.path}: invalid round arrays") from error
        return pairs, tuple(value for value in values if isinstance(value, str)) if isinstance(values, list) else ()

    def request_brief(self, request_id: int) -> Optional[Dict[str, Any]]:
        """A bounded request description for a confirmation, without reading its host list."""
        with self._transaction(write=False) as connection:
            row = connection.execute(
                "SELECT substr(key, 1, 65), substr(targets, 1, ?), substr(tcp_ports, 1, ?) "
                "FROM request WHERE id = ?", (_HISTORY_ARRAY_CHARS + 1, _HISTORY_ARRAY_CHARS + 1, request_id),
            ).fetchone()
        if row is None:
            return None
        key, targets, ports = row
        target_preview, target_count = _request_array_summary(targets)
        port_preview, port_count = _request_array_summary(ports, ports=True)
        return dict(key=key if isinstance(key, str) and len(key) <= 64 else "", targets_preview=target_preview,
                    target_count=target_count, ports_preview=port_preview, port_count=port_count)

    def run(self, run_id: str) -> Optional[RunInfo]:
        """The run with exactly this ID and its current round count, or None."""
        with self._transaction(write=False) as connection:
            row = connection.execute(f"SELECT {_RUN_COLUMNS} FROM run WHERE run.id = ?", (run_id,)).fetchone()
        return RunInfo(*row) if row is not None else None

    def runs(self, request_id: int) -> List[RunInfo]:
        """The request's runs, newest first (by ``started``)."""
        with self._transaction(write=False) as connection:
            return _run_infos(connection, request_id)

    def first_run_view(self, run_id: str) -> Optional[str]:
        """The view first chosen for an existing run ('' every view), or None when no choice is available."""
        with self._transaction(write=False) as connection:
            rows = connection.execute("SELECT id FROM run WHERE id = ?", (run_id,))
            return self.extra.view_for_runs((row[0] for row in rows), initial=True)

    def latest_request_view(self, request_key: str) -> Optional[str]:
        """The last view of the request's newest run that chose one, or None when no choice is available."""
        with self._transaction(write=False) as connection:
            rows = connection.execute(
                "SELECT run.id FROM run JOIN request ON run.request_id = request.id WHERE request.key = ?"
                " ORDER BY run.started DESC, run.rowid DESC", (request_key,))
            return self.extra.view_for_runs(row[0] for row in rows)

    def rounds(
        self,
        request_id: int,
        *,
        since: Optional[float] = None,
        before: Optional[float] = None,
        after: Optional[Cursor] = None,
        newer_than: int = 0,
        through: Optional[int] = None,
        limit: int = 500,
    ) -> List[StoredRound]:
        """
        One page: up to ``limit`` rounds of every run of the request, each with its rows, in start order (the
        id breaks a tie), never in commit order: two runs of one request can commit out of start order. The
        rounds start at or after ``since`` and before ``before``, come after ``after`` (the ``(started, id)``
        of the previous page's last round) and have an id above ``newer_than`` (those committed after a read)
        and up to ``through`` (``last_round_id`` when a read began: what another run commits during the read,
        behind its cursor or ahead of it, waits for the next one).

        @raise ValueError: ``limit`` is below 1 (SQLite reads ``LIMIT -1`` as no limit).
        """
        if limit < 1:
            raise ValueError(f"a page holds at least one round, not limit={limit}")
        match, params = _rounds_of(request_id, newer_than=newer_than, through=through, before=before, since=since,
                                   after=after)
        with self._transaction(write=False) as connection:
            found = connection.execute(
                "SELECT round.id, round.run_id, round.started, run.interval, round.observations, round.answered"
                f" {_ROUNDS} WHERE {match} ORDER BY round.started, round.id LIMIT ?",
                (*params, limit),
            ).fetchall()
            if not found:
                return []
            ids = [row[0] for row in found]
            details = connection.execute(
                "SELECT round_id, host, address, t, result, tcp FROM result"
                f" WHERE round_id IN ({', '.join('?' * len(ids))}) ORDER BY round_id, host",
                ids,
            ).fetchall()
        rows: Dict[int, List[ResultRow]] = {}
        for round_id, host, address, t, result, tcp in details:
            rows.setdefault(round_id, []).append(ResultRow(host, address, t, result, _load_tcp(tcp)))
        return [
            StoredRound(round_id, run_id, started, interval, observations, answered, tuple(rows.get(round_id, ())))
            for round_id, run_id, started, interval, observations, answered in found
        ]

    def round_observations(self, request_id: int, *, through: Optional[int] = None) -> Iterator[Tuple[float, str]]:
        """
        The start and the observation characters of every stored round of the request, with no rows and in no
        particular order (an order would make SQLite sort the whole history: the caller folds, and a fold does not
        mind), streamed from the cursor, never held whole. Up to the same ``through`` mark (``last_round_id``) as
        ``rounds``. Read inside a ``snapshot`` it is one history from the first round to the last.
        """
        match, params = _rounds_of(request_id, through=through)
        with self._transaction(write=False) as connection:
            for started, observations in connection.execute(
                f"SELECT round.started, round.observations {_ROUNDS} WHERE {match}", params
            ):
                yield float(started), observations

    def series_rounds(
        self, request_id: int, *, since: Optional[float] = None, before: Optional[float] = None, limit: int,
    ) -> Iterator[Tuple[Any, ...]]:
        """
        The request's rounds newest first by their own start (the id breaks a tie), whichever run each is in: two
        runs of one request can overlap in time, as in ``rounds``. Streamed: ``(run id, run start, interval, status,
        heartbeat, host, pid, round start, observations)`` for the rounds that started at or after ``since`` and
        before ``before``, at most ``limit + 1`` of them (the one more says that there are more); when they are
        ``limit`` or fewer and ``since`` is given, one more row follows: the round before ``since``, which a reader
        compares the oldest with (``ping_series`` folds the rows).

        The order is taken from ``round_by_run`` alone (starts and ids, sorted: no row of ``round`` is read for it);
        the observations are then read a few hundred rounds at a time, so a reader that stops early has read only
        what it took.

        @raise HistoryExpired: the request is gone.
        """
        order = " ORDER BY round.started DESC, round.id DESC LIMIT ?"
        keys = "SELECT round.id FROM run JOIN round ON round.run_id = run.id WHERE run.request_id = ?"
        with self._transaction(write=False) as connection:
            if not connection.execute("SELECT 1 FROM request WHERE id = ?", (request_id,)).fetchone():
                raise HistoryExpired()
            conditions, params = "", [request_id]
            if since is not None:
                conditions, params = conditions + " AND round.started >= ?", params + [since]
            if before is not None:
                conditions, params = conditions + " AND round.started < ?", params + [before]
            ids = [row[0] for row in connection.execute(keys + conditions + order, (*params, limit + 1))]
            if len(ids) <= limit and since is not None:
                ids += [row[0] for row in connection.execute(keys + " AND round.started < ?" + order,
                                                             (request_id, since, 1))]
            for start in range(0, len(ids), _SERIES_CHUNK):
                chunk = ids[start:start + _SERIES_CHUNK]
                found = {row[0]: row[1:] for row in connection.execute(
                    "SELECT round.id, run.id, run.started, run.interval, run.status, run.heartbeat, run.host, run.pid,"
                    " round.started, round.observations FROM round JOIN run ON run.id = round.run_id"
                    f" WHERE round.id IN ({', '.join('?' * len(chunk))})", chunk)}
                for round_id in chunk:
                    if round_id in found:
                        yield found[round_id]

    def series_empty_runs(
        self, request_id: int, *, since: Optional[float] = None, before: Optional[float] = None, limit: int,
    ) -> List[Tuple[Any, ...]]:
        """The request's runs without a round that started at or after ``since`` and before ``before``, newest first,
        at most ``limit``: ``(run id, run start, interval, status, heartbeat, host, pid)``."""
        conditions, params = "", [request_id]
        if since is not None:
            conditions, params = conditions + " AND run.started >= ?", params + [since]
        if before is not None:
            conditions, params = conditions + " AND run.started < ?", params + [before]
        with self._transaction(write=False) as connection:
            return connection.execute(
                "SELECT run.id, run.started, run.interval, run.status, run.heartbeat, run.host, run.pid FROM run"
                f" WHERE run.request_id = ?{conditions}"
                " AND NOT EXISTS (SELECT 1 FROM round WHERE round.run_id = run.id)"
                " ORDER BY run.started DESC, run.rowid DESC LIMIT ?", (*params, limit)).fetchall()

    def request_hosts(self, request_id: int) -> List[str]:
        """
        The request's host list, in its order.

        @raise HistoryExpired: the request is gone.
        @raise HistoryTooLarge: the list is larger than a history page reads.
        """
        with self._transaction(write=False) as connection:
            found = connection.execute(
                "SELECT length(hosts), CASE WHEN length(hosts) <= ? THEN hosts END FROM request WHERE id = ?",
                (_HISTORY_ROUND_CHARS, request_id)).fetchone()
        if found is None:
            raise HistoryExpired()
        if found[1] is None:
            raise HistoryTooLarge()
        try:
            return list(_host_names(found[1]))
        except (ValueError, TypeError, RecursionError) as error:
            raise StoreError(f"cannot read {self.path}: invalid hosts array") from error

    def last_round_id(self) -> int:
        """
        The id of the newest round recorded, 0 before the first. Ids follow commit order (one writer at a time)
        and AUTOINCREMENT never gives one twice, so no round at or below it can be committed later.
        """
        with self._transaction(write=False) as connection:
            return connection.execute("SELECT COALESCE(MAX(id), 0) FROM round").fetchone()[0]

    def tally_mark(self) -> Tuple[int, int, int, int]:
        """The number of rounds and the highest round id, the number of runs and their highest rowid: a round or a
        run that is added or deleted moves one of them (a round id is never given twice), so ``ping_tally`` reads
        nothing more while they stay."""
        with self._transaction(write=False) as connection:
            rounds = connection.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM round").fetchone()
            runs = connection.execute("SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM run").fetchone()
        return (*rounds, *runs)

    def round_days(self) -> List[Tuple[int, int, int, int]]:
        """``(request id, UTC day, rounds, highest round id)`` for each day on which a request's rounds started, from
        one pass over the ``round_by_run`` index (it holds the start and the id): what ``ping_tally`` compares with
        what it folded."""
        with self._transaction(write=False) as connection:
            return connection.execute(
                f"SELECT run.request_id, CAST(round.started / {_DAY} AS INTEGER), COUNT(*), MAX(round.id) {_ROUNDS}"
                " GROUP BY 1, 2").fetchall()

    def day_rounds(self, request_id: int, day: int, after: int = 0) -> Iterator[Tuple[int, float, str]]:
        """``(id, start, observations)`` of the rounds of request ``request_id`` that started on UTC day ``day`` (as
        ``round_days`` counts it) with an id above ``after``, one at a time: read inside a ``snapshot``."""
        with self._transaction(write=False) as connection:
            yield from connection.execute(
                f"SELECT round.id, round.started, round.observations {_ROUNDS} WHERE run.request_id = ?"
                f" AND round.started >= ? AND round.started < ? AND CAST(round.started / {_DAY} AS INTEGER) = ?"
                " AND round.id > ?", (request_id, day * _DAY - 1, (day + 1) * _DAY + 1, day, after))

    def round_starts(
        self, request_id: int, *, before: Optional[float] = None, since: Optional[float] = None,
        through: Optional[int] = None,
    ) -> List[Tuple[float, Optional[float]]]:
        """
        The start of each of the request's rounds and its run's interval, oldest first, without their rows: what the
        tracker needs (the median spacing of one-round runs) before it reads the rounds themselves, up to the same
        ``through`` mark (``last_round_id``) as the rounds.
        """
        match, params = _rounds_of(request_id, through=through, before=before, since=since)
        with self._transaction(write=False) as connection:
            return [
                (started, interval)
                for started, interval in connection.execute(
                    f"SELECT round.started, run.interval {_ROUNDS} WHERE {match} ORDER BY round.started, round.id",
                    params,
                )
            ]

    def oldest_round_start(self, request_id: int, *, since: Optional[float] = None) -> Optional[float]:
        """The start of the request's oldest round from ``since`` on, None without one: a follower whose first round is
        older than it lost rounds to another run's prune (the request keeps its id)."""
        match, params = _rounds_of(request_id, since=since)
        with self._transaction(write=False) as connection:
            (oldest,) = connection.execute(f"SELECT MIN(round.started) {_ROUNDS} WHERE {match}", params).fetchone()
        return None if oldest is None else float(oldest)


def id_problem(prefix: str) -> Optional[str]:
    """What is wrong with a request ID as ``--show`` and ``--follow`` take it (4 or more hex digits), or None."""
    return None if _PREFIX.fullmatch(prefix) else ID_MESSAGE.format(prefix=prefix)


def _rounds_of(
    request_id: int,
    *,
    newer_than: int = 0,
    through: Optional[int] = None,
    before: Optional[float] = None,
    since: Optional[float] = None,
    after: Optional[Cursor] = None,
) -> Tuple[str, List[Any]]:
    """The condition, over ``_ROUNDS``, for a request's rounds with an id above ``newer_than`` and up to
    ``through``, before ``before``, since ``since`` and after the ``(started, id)`` cursor ``after``."""
    conditions, params = ["run.request_id = ?", "round.id > ?"], [request_id, newer_than]
    if through is not None:
        conditions.append("round.id <= ?")
        params.append(through)
    if after is not None:
        conditions.append("(round.started > ? OR (round.started = ? AND round.id > ?))")
        params.extend([after[0], after[0], after[1]])
    if before is not None:
        conditions.append("round.started < ?")
        params.append(before)
    if since is not None:
        conditions.append("round.started >= ?")
        params.append(since)
    return " AND ".join(conditions), params


def _round_span(
    connection: "sqlite3.Connection", match: str, params: Sequence[Any]
) -> Tuple[int, Optional[float], Optional[float]]:
    """The number, first and last start of the rounds that ``match`` selects."""
    count, first, last = connection.execute(
        f"SELECT COUNT(round.id), MIN(round.started), MAX(round.started) {_ROUNDS} WHERE {match}", params
    ).fetchone()
    return int(count), first, last


def _run_infos(
    connection: "sqlite3.Connection", request_id: int, *, limit: int = -1, running: bool = False
) -> List[RunInfo]:
    """The request's runs (with ``running``, those whose row says so), newest first; ``limit`` -1 is every one."""
    only = " AND run.status = 'running'" if running else ""
    rows = connection.execute(
        f"SELECT {_RUN_COLUMNS} FROM run WHERE run.request_id = ?{only} ORDER BY run.started DESC, run.rowid DESC"
        " LIMIT ?",
        (request_id, limit),
    ).fetchall()
    return [RunInfo(*row) for row in rows]


def _request_infos(connection: "sqlite3.Connection", where: str, params: Tuple[Any, ...]) -> List[RequestInfo]:
    """The requests ``where`` selects, with their counts and newest run, newest activity first."""
    infos = []
    for request_id, key, targets, tcp_ports, hosts in connection.execute(
        f"SELECT id, key, targets, tcp_ports, hosts FROM request {where}", params
    ).fetchall():
        (runs,) = connection.execute("SELECT COUNT(*) FROM run WHERE request_id = ?", (request_id,)).fetchone()
        rounds, first, last = _round_span(connection, *_rounds_of(request_id))
        newest = _run_infos(connection, request_id, limit=1)
        infos.append(
            RequestInfo(
                id=request_id,
                key=key,
                targets=tuple(json.loads(targets)),
                tcp_ports=tuple(json.loads(tcp_ports)),
                hosts=tuple(json.loads(hosts)),
                runs=runs,
                rounds=rounds,
                first_round=first,
                last_round=last,
                newest_run=newest[0] if newest else None,
                running=tuple(_run_infos(connection, request_id, running=True)),
            )
        )
    infos.sort(key=_activity, reverse=True)
    return infos


def _activity(info: RequestInfo) -> Tuple[float, int]:
    """Newest activity: the later of the last round and the newest run's start; the newer request on a tie."""
    times = [info.last_round, info.newest_run.started if info.newest_run else None]
    return max((t for t in times if t is not None), default=float("-inf")), info.id
