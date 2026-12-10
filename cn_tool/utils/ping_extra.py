"""The ping history's extra file (ledger D-201, D-202): what cn keeps about saved Monitor targets and runs that the
history file has no place for, in a SQLite file of its own beside it, ``<history file>-extra``
(``~/.cn-ping-history.db-extra`` by default).

The history file stays what cn-mon and every earlier cn read: the five tables of schema 1 and nothing else (cn-mon
refuses a file that has a table it does not know). So the descriptions of saved targets (Get descriptions) and the
Infoblox names a Monitor run recorded are kept here, and nothing of this file is ever written into the history.

Keys are the history's text ids, never its integer row ids: a description is kept under its request's ``key``, a
name under its run's ``id`` (a uuid, never given twice), the address and the id of the round from which it holds
(``from_round``: round ids are never given twice either, and are only compared within one run). cn-mon and earlier cn
delete requests and runs without knowing this file, so nothing here cascades: ``PingStore`` compares the file with the
history after a deletion and at every prune and frees what the history no longer has, in batches (``forget``).

The file is created by the first write, and never by a read: a reader of a missing file finds nothing, as a run that
recorded no names has none. It has its own ``meta`` table (``kind`` and ``schema_version``), uses WAL and waits as long
for another connection's lock as the history does. Every method is one short transaction of its own.

A run's network view (``run_view``, #57 B: the view its names were looked up in, from its round ``from_round`` on; ''
for every view) is a table 0.16.0 did not make. ``schema_version`` moves only when an older cn would misread the file:
0.16.0 checks ``kind`` and the version, never the set of tables, so the table is added without a bump, by the first
write of a view (``CREATE TABLE IF NOT EXISTS``, in that write's transaction), and every read and sweep takes a file
without it for one with no view. 0.16.0's sweep leaves the view rows of the runs it frees; the next sweep of this code
frees them.
"""
from __future__ import annotations

import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from cn_tool.utils.ping_store import _BUSY_TIMEOUT, _SWEEP_PAUSE, _SWEEP_RESULTS, StoreError, _exists, _reported, _sqlite3, _uri

if TYPE_CHECKING:
    import sqlite3

SUFFIX = "-extra"
SCHEMA_VERSION = 1
KIND = "cn ping history extra"
TEXT_MAX = 1024  # characters of a description or a name that are kept (names_text.CELL_MAX)
CHUNK = 500  # ids in one ``IN (...)`` list

# A description is the Infoblox comment of a saved target's subnets (Get descriptions), a target without one has no
# row. A name row holds the Infoblox name and description of an address from the round ``from_round`` of its run on,
# until the run's next row for that address: a row is written only when they change ('' for both: none from then on).
_RUN_VIEW = ("CREATE TABLE {}run_view (run_id TEXT NOT NULL, from_round INTEGER NOT NULL, view TEXT NOT NULL,"
             " PRIMARY KEY (run_id, from_round)) WITHOUT ROWID")
_SCHEMA = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE description (request_key TEXT PRIMARY KEY, description TEXT NOT NULL, fetched REAL NOT NULL)"
    " WITHOUT ROWID",
    "CREATE TABLE run_name (run_id TEXT NOT NULL, address TEXT NOT NULL, from_round INTEGER NOT NULL,"
    " name TEXT NOT NULL, description TEXT NOT NULL, PRIMARY KEY (run_id, address, from_round)) WITHOUT ROWID",
    _RUN_VIEW.format(''),
)


def extra_path(history: Path) -> Path:
    """The extra file of the history file ``history``: the same name with ``-extra`` after it."""
    history = Path(history)
    return history.with_name(history.name + SUFFIX)


def address_key(text: Any) -> Optional[str]:
    """The address a name is kept under: the canonical text of an IP address (``names_lookup.canonical``, which the
    web UI asks Infoblox with), or None for a name, a zone, or an IPv4 address spelled as IPv6."""
    import ipaddress
    text = str(text or '').strip()
    if not text or '%' in text or len(text) > 64:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return None if getattr(address, 'ipv4_mapped', None) is not None else str(address)


class HistoryExtra:
    """The extra file of one history file, opened on first use; ``write`` as the history was opened."""

    def __init__(self, history: Path, *, write: bool) -> None:
        self.path = extra_path(history)
        self._write = write
        self._connection: Optional["sqlite3.Connection"] = None
        self._ready = False  # the tables are known to be there
        self._viewed = False  # the table run_view is known to be there (only a positive answer is kept)
        self._wal = False

    def close(self) -> None:
        connection, self._connection, self._viewed = self._connection, None, False
        if connection is not None:
            connection.close()

    # --- opening -------------------------------------------------------------------------------------------------

    def _open(self, *, create: bool) -> Optional["sqlite3.Connection"]:
        """The connection, opened the first time; None when the file is not there and ``create`` is false. Opened
        as it is (a ``mode=ro`` or ``mode=rw`` URI) unless ``create``, so a read never makes the file."""
        if self._connection is not None:
            return self._connection
        if create and not self._write:
            raise StoreError(f"cannot write {self.path}: opened read-only")
        if not create and not _exists(self.path):
            return None
        sqlite3 = _sqlite3()
        verb = "write" if self._write else "read"
        uri = None if create else _uri(self.path, "rw" if self._write else "ro")
        try:
            with _reported(verb, self.path):
                self._connection = sqlite3.connect(uri or str(self.path), timeout=_BUSY_TIMEOUT, isolation_level=None,
                                                   uri=uri is not None)
        except StoreError:
            if not create and not _exists(self.path):
                return None
            raise
        return self._connection

    def _schema(self, connection: "sqlite3.Connection", *, write: bool) -> bool:
        """Whether the file has the tables, creating them in an empty file when ``write``; anything but an extra file
        of this version is refused."""
        tables = {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not tables:
            if write:
                for statement in _SCHEMA:
                    connection.execute(statement)
                connection.executemany("INSERT INTO meta (key, value) VALUES (?, ?)",
                                       (("kind", KIND), ("schema_version", str(SCHEMA_VERSION))))
            return write
        meta = dict(connection.execute("SELECT key, value FROM meta")) if "meta" in tables else {}
        try:
            version = int(meta.get("schema_version"))
        except (TypeError, ValueError):
            version = None
        if meta.get("kind") == KIND and version is not None and version > SCHEMA_VERSION:
            raise StoreError(f"{self.path} was written by a newer cn (schema {version})")
        if meta.get("kind") != KIND or version != SCHEMA_VERSION:
            raise StoreError(f"{self.path} is not a cn ping history extra file")
        return True

    @contextmanager
    def _transaction(self, *, write: bool) -> Iterator[Optional["sqlite3.Connection"]]:
        """One transaction (``BEGIN IMMEDIATE`` for a write): a write creates the file and its tables when they are
        not there; a read of a missing or empty file gets None."""
        connection = self._open(create=write)
        if connection is None:
            yield None
            return
        with _reported("write" if write else "read", self.path):
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                if not self._ready:
                    self._ready = self._schema(connection, write=write)
                yield connection if self._ready else None
                connection.execute("COMMIT")
            except BaseException:
                connection.rollback()
                self._ready = self._viewed = False  # tables made in this transaction are gone with it
                raise
            if write and not self._wal:  # only once the file is known to be ours, and outside a transaction
                connection.execute("PRAGMA journal_mode = WAL").fetchone()
                self._wal = True

    # --- descriptions (D-201) ------------------------------------------------------------------------------------

    def descriptions(self) -> Dict[str, str]:
        """``{request key: description}``; empty when there is no file."""
        with self._transaction(write=False) as connection:
            if connection is None:
                return {}
            return {key: text for key, text in connection.execute("SELECT request_key, description FROM description")
                    if isinstance(key, str) and isinstance(text, str)}

    def save_descriptions(self, found: Mapping[str, Optional[str]], fetched: float) -> None:
        """Write the description of each request key of ``found`` (``None`` or '' deletes it), in one transaction."""
        if not found:
            return
        with self._transaction(write=True) as connection:
            for key, text in found.items():
                if text:
                    connection.execute(
                        "INSERT OR REPLACE INTO description (request_key, description, fetched) VALUES (?, ?, ?)",
                        (key, text[:TEXT_MAX], fetched))
                else:
                    connection.execute("DELETE FROM description WHERE request_key = ?", (key,))

    # --- names (D-202) -------------------------------------------------------------------------------------------

    def record_names(self, run_id: str, from_round: int, names: Mapping[str, Tuple[str, str]],
                     view: Optional[str] = None) -> None:
        """Write ``{address: (name, description)}``, what changed in run ``run_id`` from its round ``from_round`` on,
        and the run's network view from that round on when ``view`` is not None ('' every view), in one short
        transaction: both or neither."""
        if not names and view is None:
            return
        with self._transaction(write=True) as connection:
            connection.executemany(
                "INSERT OR REPLACE INTO run_name (run_id, address, from_round, name, description) VALUES (?, ?, ?, ?, ?)",
                [(run_id, address, from_round, str(name or '')[:TEXT_MAX], str(description or '')[:TEXT_MAX])
                 for address, (name, description) in names.items()])
            if view is not None:
                self._ensure_view(connection)
                connection.execute("INSERT OR REPLACE INTO run_view (run_id, from_round, view) VALUES (?, ?, ?)",
                                   (run_id, from_round, str(view)[:TEXT_MAX]))

    def _ensure_view(self, connection: "sqlite3.Connection") -> None:
        """The table ``run_view``, made in the write's own transaction in a file that 0.16.0 made."""
        if not self._viewed:
            connection.execute(_RUN_VIEW.format("IF NOT EXISTS "))
            self._viewed = True

    def _has_view(self, connection: "sqlite3.Connection") -> bool:
        """Whether the file has ``run_view`` (asked once per connection while it has: a read never makes it)."""
        if not self._viewed:
            self._viewed = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'run_view'").fetchone() is not None
        return self._viewed

    def run_view(self, run_id: str, round_id: int) -> Optional[str]:
        """The network view run ``run_id`` had chosen when it recorded round ``round_id`` ('' every view): its row with
        the highest ``from_round`` up to that round. None until the run chose a view."""
        with self._transaction(write=False) as connection:
            return self._round_view(connection, run_id, round_id) if connection is not None else None

    def _round_view(self, connection: "sqlite3.Connection", run_id: str, round_id: int) -> Optional[str]:
        if not self._has_view(connection):
            return None
        row = connection.execute(
            "SELECT view FROM run_view WHERE run_id = ? AND from_round <= ? ORDER BY from_round DESC LIMIT 1",
            (run_id, round_id)).fetchone()
        return row[0] if row is not None and isinstance(row[0], str) else None

    def view_for_runs(self, run_ids: Iterable[str], *, initial: bool = False) -> Optional[str]:
        """The view of the first run in ``run_ids`` that chose one. Use its first choice with ``initial``, else its last."""
        with self._transaction(write=False) as connection:
            if connection is None or not self._has_view(connection):
                return None
            direction = "ASC" if initial else "DESC"
            for run_id in run_ids:
                row = connection.execute(
                    f"SELECT view FROM run_view WHERE run_id = ? ORDER BY from_round {direction} LIMIT 1",
                    (run_id,)).fetchone()
                if row is not None and isinstance(row[0], str):
                    return row[0]
        return None

    def names(self, run_id: str, round_id: int) -> Dict[str, Tuple[str, str]]:
        """``{address: (name, description)}`` as run ``run_id`` knew them when it recorded round ``round_id``: for each
        address, its row with the highest ``from_round`` up to that round, one pass over the run's part of the primary
        key. An address whose names were cleared, a run that recorded none, and a missing file give nothing."""
        return self.names_with_view(run_id, round_id)[0]

    def names_with_view(self, run_id: str, round_id: int) -> Tuple[Dict[str, Tuple[str, str]], Optional[str]]:
        """Read the recorded names and their view from the same snapshot of the extra file."""
        with self._transaction(write=False) as connection:
            if connection is None:
                return {}, None
            names = {address: (name, description) for address, name, description, _ in connection.execute(
                "SELECT address, name, description, MAX(from_round) FROM run_name WHERE run_id = ? AND from_round <= ?"
                " GROUP BY address", (run_id, round_id))
                if isinstance(name, str) and isinstance(description, str) and (name or description)}
            return names, self._round_view(connection, run_id, round_id)

    def has_run_recording(self, run_id: str) -> bool:
        """Whether the run already recorded any names or a view, even if it later cleared the names."""
        with self._transaction(write=False) as connection:
            if connection is None:
                return False
            if connection.execute("SELECT 1 FROM run_name WHERE run_id = ? LIMIT 1", (run_id,)).fetchone():
                return True
            return self._has_view(connection) and connection.execute(
                "SELECT 1 FROM run_view WHERE run_id = ? LIMIT 1", (run_id,)).fetchone() is not None

    # --- what the history no longer has --------------------------------------------------------------------------

    def held(self) -> Tuple[List[str], Dict[str, float]]:
        """The run ids that have names or a view, one indexed step per run, and ``{request key: fetched}`` of the
        descriptions: what ``PingStore`` looks for in the history. Nothing when there is no file."""
        with self._transaction(write=False) as connection:
            if connection is None:
                return [], {}
            found = set()
            for table in ("run_name", "run_view") if self._has_view(connection) else ("run_name",):
                last = ''
                while True:
                    row = connection.execute(f"SELECT run_id FROM {table} WHERE run_id > ? ORDER BY run_id LIMIT 1",
                                             (last,)).fetchone()
                    if row is None:
                        break
                    found.add(last := row[0])
            keys = {key: fetched for key, fetched in connection.execute("SELECT request_key, fetched FROM description")}
        return sorted(found), keys

    def forget(self, runs: Sequence[str], keys: Mapping[str, float]) -> int:
        """Delete the names and views of ``runs`` and the descriptions of ``keys`` (each only as it was fetched then, so one
        saved again since stays), as ``PingStore.sweep`` frees rounds: at most ``_SWEEP_RESULTS`` rows in one short
        transaction, with a pause of ``_SWEEP_PAUSE`` between two, nothing held. Returns the number of rows deleted."""
        pending, described, freed, batches = list(runs), list(keys.items()), 0, 0
        while pending or described:
            if batches:
                time.sleep(_SWEEP_PAUSE)
            batches += 1
            with self._transaction(write=True) as connection:
                budget = _SWEEP_RESULTS
                while described and budget > 0:
                    chunk, described = described[:CHUNK], described[CHUNK:]
                    deleted = connection.executemany(
                        "DELETE FROM description WHERE request_key = ? AND fetched = ?", chunk).rowcount
                    freed, budget = freed + max(deleted, 0), budget - len(chunk)
                while pending and budget > 0:
                    deleted = connection.execute(
                        "DELETE FROM run_name WHERE run_id = ? AND (address, from_round) IN"
                        " (SELECT address, from_round FROM run_name WHERE run_id = ? LIMIT ?)",
                        (pending[-1], pending[-1], budget)).rowcount
                    freed, budget = freed + deleted, budget - deleted
                    run_id = pending[-1]
                    if connection.execute("SELECT 1 FROM run_name WHERE run_id = ? LIMIT 1", (run_id,)).fetchone() is not None:
                        continue
                    if self._has_view(connection):
                        deleted = connection.execute(
                            "DELETE FROM run_view WHERE run_id = ? AND from_round IN"
                            " (SELECT from_round FROM run_view WHERE run_id = ? LIMIT ?)",
                            (run_id, run_id, budget)).rowcount
                        freed, budget = freed + deleted, budget - deleted
                        if connection.execute("SELECT 1 FROM run_view WHERE run_id = ? LIMIT 1", (run_id,)).fetchone() is not None:
                            continue
                    pending.pop()  # the run has no row left
        return freed

    def vacuum(self) -> None:
        """Give the file's free pages back (after Delete all and ``--clear``); nothing when there is no file."""
        connection = self._open(create=False)
        if connection is not None:
            with _reported("write", self.path):
                connection.execute("VACUUM")
