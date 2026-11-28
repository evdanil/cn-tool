"""Recent and pinned target sets (R4-01, tracker S2): the rules, pure.

A *set* is the text of a Targets box as the user typed it, never the lines it expands to. **Recent**: the controller
keeps the last ten accepted requests of each tool with a Targets box (Subnets, IP, Ping, Monitor) in memory
(``Recents``): shared by the tabs of a session, gone at Quit, never in a file. **Pinned**: sets the user named, kept in
the state file (``prefs``, key ``pinned``), at most twenty per tool.

A set is held to the budget of the box it is written into (``target_cap``): one over it is never kept as a recent set,
and one that is over it anyway (a hand-edited file) is dropped on reading and refused when chosen (``use_refusal``).
Nothing secret is stored: a text with a link that carries a user name or password, or a ``user:password@host`` target,
is not pinned.

Limits of ``pinned``: twenty per tool, 16 KiB a set, and ``PINNED_BUDGET`` (192 KiB) for all of them together, so that
the 256 KiB state file always has room for its other keys. Pin and Unpin change only the valid entries of their tool
and keep every other entry of the file as it is (``pin_set`` and ``unpin_set`` run under ``prefs``' lock).

No web stack is imported here (``target_sets_ui`` draws the sets).
"""
from __future__ import annotations

import re
import threading
from datetime import datetime, timezone
from time import time

from . import prefs, target_cap
from .texts import plural

TOOLS = ('subnet', 'ip', 'ping', 'monitor')  # the tools that have a Targets box
RECENT_LIMIT = 10
PINNED_LIMIT = 20  # per tool
NAME_MAX = 60
PIN_MAX_BYTES = 16 * 1024
PINNED_BUDGET = 192 * 1024  # all pinned sets, every tool: the state file's 256 KiB keeps room for its other keys
HEAD_LINES = 2  # items shown in a label
HEAD_CHARS = 40
# A link's authority with a user name (``//user@``), or a user name and a password (``//user:pass@``, the password may
# hold a "/"). A port (``//host:80/path@x``) is not a password; the scheme is optional (``//u:p@h``).
_LINK_CREDENTIALS = re.compile(r'//[^\s/:@?#]*(?::(?!\d+(?:/|$))[^\s@?#]*)?@')
# user:password@host without a scheme. The password may hold a "/" but does not start with one or with a port
# followed by a path (``host:80/path@x``); plain ``user@host`` is fine. ``mailto:bob@example.com`` and ``sip:`` forms
# look the same and are refused too.
_BARE_CREDENTIALS = re.compile(r'(?<!\S)[^\s/:@]+:(?![\d/]+(?:/|$)|/)[^\s@]+@\S')
_COMMENT = re.compile(r'(?:^|\s)#.*$')  # a "#" that starts a line or follows white space


def _key(text):
    return (text or '').strip()


class Recents:
    """The recent sets of each tool, newest first: ``{text, at, count, head}`` (the text as typed, when it was accepted,
    how many lines it sent, and its first items for a label). One entry per text. Thread safe."""

    def __init__(self, limit=RECENT_LIMIT, clock=time):
        self._limit, self._clock = limit, clock
        self._lists = {}
        self._lock = threading.Lock()

    def add(self, tool, text, lines):
        """Keep ``text`` (the box's text, or the request's lines joined) for ``tool``; True when it was kept. Blank
        texts, other tools, and texts over a box's budget are not kept."""
        if tool not in TOOLS or not _key(text) or target_cap.too_long(text):
            return False
        items = [str(line).strip() for line in lines if str(line).strip()]
        entry = dict(text=text, at=int(self._clock()), count=len(items),
                     head=[item[:HEAD_CHARS] for item in items[:HEAD_LINES]])
        with self._lock:
            kept = [old for old in self._lists.get(tool, ()) if _key(old['text']) != _key(text)]
            self._lists[tool] = ([entry] + kept)[:self._limit]
        return True

    def entries(self, tool):
        with self._lock:
            return [dict(entry, head=list(entry['head'])) for entry in self._lists.get(tool, ())]

    def clear(self):
        with self._lock:
            self._lists.clear()


def recent_label(entry):
    """'12 targets · 10:34 UTC · 10.20.30.0/24, 10.20.31.0/24, …' (the ellipsis when there are more items)."""
    count = entry['count']
    when = datetime.fromtimestamp(int(entry['at']), timezone.utc).strftime('%H:%M UTC')
    head = ', '.join(entry['head']) + (', …' if count > len(entry['head']) else '')
    return f"{plural(count, 'target')} · {when}" + (f' · {head}' if head else '')


def _start(text):
    items = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            items.append(line[:HEAD_CHARS])
            if len(items) > HEAD_LINES:
                break
    return ', '.join(items[:HEAD_LINES]) + (', …' if len(items) > HEAD_LINES else '')


def pinned_label(entry):
    """'Core routers · 10.0.0.1, 10.0.0.2, …': the name and the first items."""
    start = _start(entry['text'])
    return f"{entry['name']} · {start}" if start else entry['name']


def carries_credentials(text):
    """True when a line (its ``#`` comment left out) has a user name or a password in a link or as user:password@host."""
    for line in (text or '').splitlines():
        line = _COMMENT.sub('', line)
        if _LINK_CREDENTIALS.search(line) or _BARE_CREDENTIALS.search(line):
            return True
    return False


def _encodable(text):
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:  # a lone surrogate: the page could not show it
        return False
    return True


def _valid(item):
    return (isinstance(item, dict) and item.get('tool') in TOOLS and isinstance(item.get('name'), str)
            and isinstance(item.get('text'), str) and item['name'].strip() and len(item['name'].strip()) <= NAME_MAX
            and _key(item['text']) and not target_cap.too_long(item['text'])
            and _encodable(item['name']) and _encodable(item['text']))


def clean(raw):
    """The usable sets of ``raw`` (what the file held): three fields each, malformed ones and later repeats of a name
    dropped."""
    if not isinstance(raw, list):
        return []
    result, names = [], set()
    for item in raw:
        if not _valid(item):
            continue
        name = item['name'].strip()
        if (item['tool'], name.casefold()) in names:
            continue
        names.add((item['tool'], name.casefold()))
        result.append(dict(tool=item['tool'], name=name, text=item['text']))
    return result


def hidden_line(count, path):
    """The sentence about saved entries this version cannot show ('' when there are none)."""
    if count <= 0:
        return ''
    return f"{plural(count, 'saved entry', 'saved entries')} this version cannot show {'is' if count == 1 else 'are'} kept in {path}."


def for_tool(pinned, tool):
    return [item for item in pinned if item['tool'] == tool]


def _size(entries):
    """The bytes ``entries`` take in the file: the file's own encoding (indent, and the escaped fallback)."""
    return len(prefs.encode({'pinned': entries}))


def pin(raw, tool, name, text):
    """``(new list, '')`` with the set added, or ``(None, reason)``. ``raw`` is what the file holds under ``pinned``
    (a list): every entry in it is kept as it is, those this version does not understand too."""
    name = (name or '').strip()
    if tool not in TOOLS:
        return None, 'This tool has no Targets box.'
    if not name:
        return None, 'Enter a name for the set.'
    if len(name) > NAME_MAX:
        return None, f'Use a name of at most {NAME_MAX} characters.'
    if not _key(text):
        return None, 'The Targets box holds nothing to pin.'
    if not (_encodable(name) and _encodable(text)):
        return None, 'This text has a character that cannot be saved.'
    if len(text.encode('utf-8')) > PIN_MAX_BYTES:
        return None, 'This set is too long to pin (over 16 KiB).'
    if carries_credentials(text):
        return None, 'Not pinned: it has a user name or password in a link or as user:password@host (mailto: and sip: addresses look like that too), and a pinned set is kept in a file.'
    kept = list(raw) if isinstance(raw, list) else []
    mine = for_tool(clean(kept), tool)
    if any(item['name'].casefold() == name.casefold() for item in mine):
        return None, f'The name {name} is already used for a pinned set.'
    same = next((item for item in mine if _key(item['text']) == _key(text)), None)
    if same:
        return None, f"This set is already pinned as {same['name']}."
    if len(mine) >= PINNED_LIMIT:
        return None, f'At most {PINNED_LIMIT} sets can be pinned for one tool. Unpin one first.'
    new = kept + [dict(tool=tool, name=name, text=text)]
    if _size(new) > PINNED_BUDGET:
        return None, f'The pinned sets are full ({PINNED_BUDGET // 1024} KiB for all tools together). Unpin a set first.'
    return new, ''


def unpin(raw, tool, name):
    """``raw`` without the valid entry of ``tool`` called ``name``; everything else stays as it is."""
    return [item for item in (raw if isinstance(raw, list) else [])
            if not (_valid(item) and item['tool'] == tool and item['name'].strip() == name)]


def use_refusal(text):
    """The message when ``text`` cannot be written into a box (the server's writes do not pass the browser's guard),
    else ''."""
    return target_cap.MESSAGE if target_cap.too_long(text) else ''


def load_pinned():
    """``(sets, problem)``: the pinned sets in the state file, and why the file is ignored ('' when it is not)."""
    sets, _, problem = pinned_view()
    return sets, problem


def pinned_view():
    """``(sets, hidden, problem)``: as ``load_pinned``, and how many saved entries are not shown (kept in the file)."""
    state = prefs.load()
    raw = state.data.get('pinned')
    sets = clean(raw)
    return sets, (len(raw) - len(sets) if isinstance(raw, list) else 0), state.problem


FULL = 'The state file is full (256 KiB). Unpin a set first.'


def _change(function):
    def change(old):
        if old is not None and not isinstance(old, list):
            raise prefs.Refusal('The pinned key of the state file is not a list. It was left as it is.')
        return function(old or [])
    return change


def pin_set(tool, name, text):
    """Pin ``text`` as ``name`` for ``tool``, the whole read-modify-write under the file's lock; '' when written, else
    the reason."""
    def pinned(old):
        new, why = pin(old, tool, name, text)
        if new is None:
            raise prefs.Refusal(why)
        return new
    problem = prefs.update('pinned', _change(pinned))
    return FULL if problem == prefs.OVER_CAP else problem


def unpin_set(tool, name):
    """Remove the set ``name`` of ``tool``; '' when written (also when there was none), else the reason."""
    return prefs.update('pinned', _change(lambda old: unpin(old, tool, name)))
