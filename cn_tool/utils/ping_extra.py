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
"""
from __future__ import annotations

import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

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
_SCHEMA = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE description (request_key TEXT PRIMARY KEY, description TEXT NOT NULL, fetched REAL NOT NULL)"
    " WITHOUT ROWID",
    "CREATE TABLE run_name (run_id TEXT NOT NULL, address TEXT NOT NULL, from_round INTEGER NOT NULL,"
    " name TEXT NOT NULL, description TEXT NOT NULL, PRIMARY KEY (run_id, address, from_round)) WITHOUT ROWID",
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
        self._wal = False

    def close(self) -> None:
        connection, self._connection = self._connection, None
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

    def record_names(self, run_id: str, from_round: int, names: Mapping[str, Tuple[str, str]]) -> None:
        """Write ``{address: (name, description)}``, what changed in run ``run_id`` from its round ``from_round`` on,
        in one short transaction."""
        if not names:
            return
        with self._transaction(write=True) as connection:
            connection.executemany(
                "INSERT OR REPLACE INTO run_name (run_id, address, from_round, name, description) VALUES (?, ?, ?, ?, ?)",
                [(run_id, address, from_round, str(name or '')[:TEXT_MAX], str(description or '')[:TEXT_MAX])
                 for address, (name, description) in names.items()])

    def names(self, run_id: str, round_id: int) -> Dict[str, Tuple[str, str]]:
        """``{address: (name, description)}`` as run ``run_id`` knew them when it recorded round ``round_id``: for each
        address, its row with the highest ``from_round`` up to that round, one pass over the run's part of the primary
        key. An address whose names were cleared, a run that recorded none, and a missing file give nothing."""
        with self._transaction(write=False) as connection:
            if connection is None:
                return {}
            return {address: (name, description) for address, name, description, _ in connection.execute(
                "SELECT address, name, description, MAX(from_round) FROM run_name WHERE run_id = ? AND from_round <= ?"
                " GROUP BY address", (run_id, round_id))
                if isinstance(name, str) and isinstance(description, str) and (name or description)}

    # --- what the history no longer has --------------------------------------------------------------------------

    def held(self) -> Tuple[List[str], Dict[str, float]]:
        """The run ids that have names, one indexed step per run, and ``{request key: fetched}`` of the descriptions:
        what ``PingStore`` looks for in the history. Nothing when there is no file."""
        with self._transaction(write=False) as connection:
            if connection is None:
                return [], {}
            runs: List[str] = []
            while True:
                row = connection.execute("SELECT run_id FROM run_name WHERE run_id > ? ORDER BY run_id LIMIT 1",
                                         (runs[-1] if runs else '',)).fetchone()
                if row is None:
                    break
                runs.append(row[0])
            keys = {key: fetched for key, fetched in connection.execute("SELECT request_key, fetched FROM description")}
        return runs, keys

    def forget(self, runs: Sequence[str], keys: Mapping[str, float]) -> int:
        """Delete the names of ``runs`` and the descriptions of ``keys`` (each only as it was fetched then, so one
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
                    if connection.execute("SELECT 1 FROM run_name WHERE run_id = ? LIMIT 1", (pending[-1],)).fetchone() is None:
                        pending.pop()  # the run has no row left
        return freed

    def vacuum(self) -> None:
        """Give the file's free pages back (after Delete all and ``--clear``); nothing when there is no file."""
        connection = self._open(create=False)
        if connection is not None:
            with _reported("write", self.path):
                connection.execute("VACUUM")
