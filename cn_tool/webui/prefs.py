"""The web UI's one state file: ``~/.cn-web-state.json`` (R4-01, plan Q8).

What must outlive a restart goes here, because ``localStorage`` cannot: the origin's port is new at every start. Today
that is the pinned target sets (``target_sets``); other packages add their own keys through ``update``.

The file is a UTF-8 JSON object of at most 256 KiB (``MAX_BYTES``; a BOM is accepted on reading). It is written to a
private temporary file made beside it (``tempfile.mkstemp``: new, never followed through a link, mode 0600), flushed and
fsynced, then ``os.replace``d (tried again for a moment on Windows, ``oscompat.replace_file``) and the directory is
fsynced on POSIX, so a reader never sees half of it and a crash leaves the old or the new file, not an empty one. A
file that is empty or only white space is no state. A file that cannot be read (unreadable, not a regular file, not
text, over the cap, not JSON, not an object) is *ignored* for reading, with a line that says why and where
(``State.problem``), and is never overwritten: it may be the user's own, half edited. A link at the file's own name is
followed on reading and replaced by a regular file on writing. Nothing secret belongs in it. Standard library only.
"""
from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from cn_tool.utils import oscompat

STATE_NAME = '.cn-web-state.json'
MAX_BYTES = 256 * 1024
OVER_CAP = 'Could not save: the state file would be over 256 KiB.'
STALE_TEMPORARY_SECONDS = 3600  # a temporary file a crash left behind goes with the next write
_LOCK = threading.Lock()  # the tabs of a session share one process: a read-modify-write is one step


class Refusal(Exception):
    """Raised by a ``change`` function of ``update`` to refuse: its message is what ``update`` returns, nothing is
    written."""


@dataclass(frozen=True)
class State:
    """What the file holds (``data``, empty when there is none or it cannot be read) and ``problem``, a sentence that
    says why it cannot be read ('' when it can, or when there is no file yet)."""
    data: dict = field(default_factory=dict)
    problem: str = ''


def state_path() -> Path:
    return Path.home() / STATE_NAME


def _read() -> State:
    path = state_path()
    where = f'The state file {path}'
    # O_NONBLOCK: a FIFO at the name must not hang the open; the type is checked on the descriptor.
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        descriptor = os.open(str(path), flags)
    except FileNotFoundError:
        return State()
    except OSError as error:
        return State(problem=f'{where} cannot be read ({error.strerror or type(error).__name__}).')
    try:
        with os.fdopen(descriptor, 'rb') as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return State(problem=f'{where} is not a regular file.')
            raw = handle.read(MAX_BYTES + 1)
    except OSError as error:
        return State(problem=f'{where} cannot be read ({error.strerror or type(error).__name__}).')
    if len(raw) > MAX_BYTES:
        return State(problem=f'{where} is over 256 KiB.')
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        return State(problem=f'{where} is not valid text (UTF-8).')
    if not text.strip():
        return State()  # a crash can leave it empty: that is no state, not a broken one
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return State(problem=f'{where} is not valid JSON.')
    if not isinstance(data, dict):
        return State(problem=f'{where} is not a JSON object.')
    return State(data)


def load() -> State:
    """The file's content, or why it is ignored."""
    with _LOCK:
        return _read()


def encode(data: dict) -> bytes:
    try:
        return json.dumps(data, ensure_ascii=False, indent=1).encode('utf-8')
    except UnicodeEncodeError:  # a lone surrogate (\ud800) under some key: escaped, it is valid JSON and reads back
        return json.dumps(data, ensure_ascii=True, indent=1).encode('ascii')


def _remove_stale_temporaries(directory: Path) -> None:
    try:
        old = time.time() - STALE_TEMPORARY_SECONDS
        for path in directory.glob(f'{STATE_NAME}.*.tmp'):
            try:
                if path.is_file() and not path.is_symlink() and path.stat().st_mtime < old:
                    path.unlink()
            except OSError:
                pass
    except OSError:
        pass


def _sync_directory(directory: Path) -> None:
    if oscompat.is_windows():
        return
    try:
        descriptor = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def update(key: str, change) -> str:
    """Set ``key`` to ``change(old)`` (``old`` is its value, or None) and write the file, keeping every other key.
    ``change`` runs under the lock, so a read-modify-write of one key cannot lose another's; it may raise ``Refusal``.
    Returns '' when it was written, else the reason it was not: the file cannot be read (it is left as it is), the
    result would pass the cap, ``change`` refused or failed, or the disk refused. ``change`` must not call ``load()``
    or ``update()``: ``_LOCK`` is a plain ``Lock`` and the thread would wait for itself."""
    with _LOCK:
        state = _read()
        if state.problem:
            return state.problem + ' It was left as it is.'
        try:
            data = dict(state.data)
            data[key] = change(data.get(key))
            content = encode(data)
        except Refusal as refusal:
            return str(refusal)
        except (TypeError, ValueError, RecursionError):
            return 'Could not save: the state could not be written as JSON.'
        if len(content) > MAX_BYTES:
            return OVER_CAP
        target = state_path()
        _remove_stale_temporaries(target.parent)
        temporary = None
        try:
            descriptor, name = tempfile.mkstemp(prefix=f'{STATE_NAME}.', suffix='.tmp', dir=str(target.parent))
            temporary = Path(name)
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            oscompat.replace_file(temporary, target)
            temporary = None
            _sync_directory(target.parent)
        except OSError as error:
            if temporary is not None:
                try:
                    temporary.unlink()
                except OSError:
                    pass
            return f'Could not save {target} ({error.strerror or type(error).__name__}).'
        return ''
