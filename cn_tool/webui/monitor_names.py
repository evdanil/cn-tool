"""Infoblox names on the Monitor page (R4-08d): the names bar of the live view, the live table's two columns, the Map
popup's two lines and the sentence the round summary says when a names job ends.

The top is pure (``columns``, ``popup_address``, ``popup_lines``, ``Note``, ``counts_of``); ``MonitorNames`` draws, and
imports the web stack when it is built. Design: the addendum ``docs/plans/webui-r4-08cd-pages.md`` (1.3 to 1.7, 4.3).

The page's five lines (``monitor.py``): the checkbox joins the live bar (``checkbox``), its line and button are an
element of their own in the same row of that bar (``line``), the poll awaits ``follow``, ``started`` marks a run this tab started,
and the live table reads ``columns`` and ``asks``. The live Map asks ``popup`` for its lines.

- The box follows the start choice on load (``names_text.Tab`` in the tab's ``MonitorTab``) and nothing is sent for a round: one
  automatic names job for a run this tab started, at its first complete round, and never again by itself.
- The counts (how many of the round's addresses are known) are the worker's, read with a page of the live table that
  asks for names: once for a round and a ``names_revision`` while the box is ticked, never while it is off.
- An unticked Monitor is laid out as before (P13): the line takes no height until the box is ticked or a names job of
  the Monitor runs; the helper is then a visually hidden text that describes the box, and its ``title``. Without
  Infoblox the box is off and says so in the same way.
- The Table's names are joined by the worker (its filter, sort and export cover them); the popup's are joined here,
  from the session's copy (P8: no key of the popup's answer changes).
"""
from __future__ import annotations

import json

from . import names_lookup, names_text
from .names_text import DESCRIPTION, NAME, Counts

POPUP_MAX = 200  # characters of a description in the popup (the table has the whole text)
QUIET, FALLBACK = 'cn-names-quiet', '.cn-live-switch [aria-pressed=true]'  # (the focus when the bar hides: the view's button)
# The line shares the live bar's row (it wraps inside its own box, and to a row of its own on a phone), so a tick moves
# nothing below the bar on a desktop; it is gone while it has nothing to say; the 40 px checkbox does not raise the bar.
CSS = (f'.cn-live-bar > .cn-names-line {{ flex:1 1 16em; align-self:center; }} .cn-names-line.{QUIET} {{ display:none; }} '
       '.cn-live-bar > [data-names-box], .cn-live-bar .cn-names-view-picker { margin-block:-4px; }')
# Whether the focus is in the live table is the browser's own note (``TRACK``, listeners on the table's area, which
# go with it): a rebuild of the table takes the focused element away without an event, so the note still says "in the
# table", and ``REFOCUS`` (sent after the rebuild) puts the focus on the new table's region once it is mounted, unless
# the user is somewhere else by then. Nothing here waits for an answer of the browser: a question asked before the
# rebuild, with a time limit, lost the focus to the body whenever a loaded server answered late (Windows VM, 3.10).
TRACK = '''(() => { let tries = 100; const go = () => { const area = document.querySelector('.cn-live-table-area');
if (!area) { if (tries-- > 0) setTimeout(go, 50); return; }
window.cnLiveTableFocus = area.contains(document.activeElement);
if (area.cnNamesFocus) return;
area.cnNamesFocus = true;
area.addEventListener('focusin', () => { window.cnLiveTableFocus = true; });
area.addEventListener('focusout', event => { const gone = event.target, to = event.relatedTarget;
  if (to) window.cnLiveTableFocus = area.contains(to);
  else setTimeout(() => { if (gone.isConnected && !area.contains(document.activeElement)) window.cnLiveTableFocus = false; }); });
}; go(); })()'''
REFOCUS = '''(() => { if (!window.cnLiveTableFocus) return; let tries = 60; const go = () => {
const region = document.getElementById(%s), active = document.activeElement;
if (!region) { if (tries-- > 0) setTimeout(go, 50); return; }
if (!active || active === document.body || !active.isConnected) region.focus({preventScroll: true}); }; go(); })()'''


def columns(base, counts, *, shown):
    """``base`` (the live table's columns) with **Infoblox name** when an address of the round is known and
    **Description** when one has a description, directly after Address; ``base`` itself while the tab draws no
    names. The worker pages the rows, so the table cannot hide an empty column itself (``Column.hide_if_empty``)."""
    if not shown or not counts.known:
        return base
    from .monitor_tables import NAME_COLUMNS
    at = next((index + 1 for index, column in enumerate(base) if column.key == 'address'), len(base))
    return tuple(base[:at]) + NAME_COLUMNS[:2 if counts.described else 1] + tuple(base[at:])


def popup_address(host):
    """The canonical address the names of a popup's host are known by (its address, or a target that is one), or
    None: a cell that is no host, or a name that did not resolve."""
    if not host.get('host'):
        return None
    return names_lookup.canonical(host.get('address') or host.get('target'))


def popup_lines(lines, cells):
    """The popup's ``[label, value]`` lines with the two of ``cells`` (``names_text.cells``; None: none) after
    ``Address``, or after ``Target`` when the popup has no Address line, and so before ``State``. Each only with a
    value; the description is cut at ``POPUP_MAX``."""
    description = str((cells := cells or {}).get('description') or '')
    if len(description) > POPUP_MAX:
        description = description[:POPUP_MAX - 1] + '…'
    added = [[label, value] for label, value in ((NAME, str(cells.get('name') or '')), (DESCRIPTION, description))
             if value]
    if not added:
        return lines
    at = next((index + 1 for index, line in enumerate(lines) if line[0] == 'Address'), 1)
    return [*lines[:at], *added, *lines[at:]]


def counts_of(found):
    """The bar's ``Counts`` from the ``names`` object of a live page (``monitor_live_rows.joined``)."""
    found = found or {}
    return Counts(found.get('addresses', 0), found.get('known', 0), found.get('pending', 0),
                  found.get('described', 0), found.get('oldest'))


class Note:
    """What the round summary says of a names job: held for the round it was said in, dropped with the next."""

    def __init__(self):
        self.text, self.revision = '', None

    def say(self, text, revision):
        self.text, self.revision = text, revision

    def at(self, revision):
        if self.text and revision != self.revision:
            self.text = ''
        return self.text


class MonitorNames:
    """``kept`` is the tab's ``MonitorTab`` (its ``names`` is the box), ``live_map`` the page's ``LiveMap`` (it asks
    ``popup`` for its lines) and ``poll`` the page's poll, awaited after an answer of the sign-in dialog."""

    def __init__(self, controller, scope, kept, live_map, *, poll):
        from .names_bar import NamesBar
        from .sign_in import SignInFlow
        self.controller, self.scope, self.tab, self._poll = controller, scope, kept.names, poll
        self.live_map, live_map.names = live_map, self
        self._popups = None    # the bar's version the Map's popups were filled under
        self.snapshot = self.key = None  # the session's snapshot and the round on screen: (job, run id, revision)
        self._measured, self._counts = None, Counts()
        self._columns, self._rows = (), None  # the names columns the table was built with; the version of its rows
        self._note, self._tracking = Note(), False
        self.helper = self.holder = self.start_box = None
        self.bar = NamesBar(controller, scope, 'monitor', tab=self.tab, measure=self._measure,
                            say=lambda text: self._note.say(text, self.key[2] if self.key else None),
                            sign_in_started=lambda job: self.sign_in.started(job), fallback=FALLBACK)
        # The Monitor needs no login; a names job may. The lookup pages' dialog; the focus goes back to the checkbox.
        self.sign_in = SignInFlow(
            controller, fallback=self._focus_box, client=scope.client,
            store=lambda: getattr(self.snapshot, 'credential_store', None) or {},
            restored=lambda: getattr(self.snapshot, 'saved_login_restored', False), after_reply=self._after_reply,
            active_job=lambda: controller.page_snapshot('monitor').state.active_job_id)
        scope.on_leave(self.sign_in.leave)

    # --- drawn by the page ----------------------------------------------------------------------------------------

    def checkbox(self):
        """The checkbox, into the live bar; shown once the run on screen has a complete round."""
        from nicegui import ui
        self.scope.head_once('monitor-names', css=CSS)
        box = self.bar.build_box()
        box.set_visibility(False)
        self.helper = ui.label(names_text.HELPER).classes('cn-sr-only')  # the box's description while the line is away
        return box

    def line(self):
        """The line and the button, in the live bar after the box: no room until there is something to say."""
        self.holder = self.bar.build_line().classes(QUIET)
        return self.holder

    def columns(self, base):
        """The columns the live table is built with now (the page calls it when it builds the table)."""
        self._columns = self._wanted()
        self._rows = (self.bar.version, self.snapshot.names_revision if self.snapshot and self.bar.shown else None)
        return columns(base, self.bar.counts, shown=self.bar.shown)

    def asks(self):
        """Whether a page of the live table is asked with names (``LiveSource``'s ``names``)."""
        return self.bar.shown

    def note(self, revision):
        """The sentence for the round summary: how a names job ended, for the round it ended in."""
        return self._note.at(revision)

    def _focus_box(self):
        return [f'#{box.html_id}' for box in (self.bar.box, self.start_box) if box is not None]

    def started(self, ticked):
        """This tab started the Monitor that runs now: it is looked up by itself, once, at its first complete round."""
        self.tab.on = self.tab.auto = ticked
        self.tab.chosen = True
        self.bar.started(self.controller.page_snapshot('monitor').state.monitor_job_id)

    def popup(self, lines, host):
        """The Map popup's lines with the Infoblox name and description of ``host`` (the worker's answer for a cell),
        from the session's copy, while the tab draws names."""
        address = popup_address(host) if self.bar.shown else None
        if address is None:
            return lines
        view = getattr(self.snapshot, 'monitor_names_view', None)
        return popup_lines(lines, names_text.cells(self.controller.names([address], **({'view': view} if view is not None else {})).get(address)))

    # --- the page's poll ------------------------------------------------------------------------------------------

    async def follow(self, state, key, handle, redraw):
        """From the page's poll. ``state`` is the session's snapshot (not the Monitor's view of it: the names job is
        in the one-shot slot), ``key`` the round on screen as ``(job, run id, revision)`` (None: no complete round),
        ``handle()`` the live table and ``redraw()`` builds it again. Answers whether the page is still there."""
        self.snapshot, self.key = state, key
        if self._looking(state) or self.bar.listing(state) or self.sign_in.dialog is not None or self.sign_in.prompt is not None:
            await self.sign_in.follow()  # only a names job of the Monitor asks for a password on this page
            if not self.scope.alive:
                return False
        await self.bar.follow(state, result_job=key[0] if key else None, visible=key is not None)
        if not self.scope.alive:
            return False
        self._dress(key is not None)
        if not self.tab.on:
            self._note.say('', None)  # the sentence goes with the box
        # What the tab draws of the names now: the bar's own version, and the session's revision while names are drawn
        # (another tool's lookup, in another tab, may have learnt an address of this round).
        drawn = (self.bar.version, state.names_revision if self.bar.shown else None)
        if drawn != self._popups:  # the browser keeps a cell's lines for the round: read again from now on
            self._popups = drawn
            self.live_map.draw()
        table = handle()
        if table is None:
            return True
        if not self._tracking:
            self._tracking = True
            self.scope.client.run_javascript(TRACK)
        if self._wanted() != self._columns:  # a names job ended, or the box changed: never for a round by itself
            await redraw()
            if not self.scope.alive:
                return False
            table = handle()
            if table is not None and table.region is not None:  # as Show in table: to the table's region
                self.scope.client.run_javascript(REFOCUS % json.dumps(table.region.html_id))
        elif drawn != self._rows:  # more names for the columns drawn: the rows are read again, in place
            self._rows = drawn
            self.scope.task(table.refresh(), name='monitor-live-names')
        return True

    @staticmethod
    def _looking(state):
        return state.active_lookup_type == 'names' and (state.active_request or {}).get('names_for') == 'monitor'

    def _wanted(self):
        return tuple(column.key for column in columns((), self.bar.counts, shown=self.bar.shown))

    def _dress(self, ready):
        """The box is there for a run with a complete round. While the bar has nothing to say beyond its helper (the
        box is off, or Infoblox is not set up), the line takes no height and the helper describes the box."""
        bar = self.bar
        quiet = bar.row in (3, 4) or not bar.line.text
        text = names_text.NOT_SET_UP if bar.row == 3 else names_text.HELPER
        bar.box.set_visibility(ready)
        self.helper.set_text(text if quiet else '')  # (the line says the state then: no second text beside the box)
        props, described = bar.box._props, (self.helper if quiet else bar.line).html_id
        if props.get('aria-describedby') != described or props.get('title') != (text if quiet else None):
            props['aria-describedby'] = described
            props.pop('title', None)
            props.update({'title': text} if quiet else {})
            bar.box.update()
        self.holder.classes(add=QUIET) if quiet or not ready else self.holder.classes(remove=QUIET)

    async def _measure(self):
        """The ``Counts`` of the round on screen, from the worker (None: the page was left, or this run could not be
        measured yet). Nothing is asked while the box is off, and the counts of a run stand while a names job of the
        Monitor runs: its names come in one update."""
        key, state = self.key, self.snapshot
        if key is None or state is None or not self.tab.on:
            return Counts()
        # (the bar's revision and reads, and the session's: another tool's lookup may know an address of this round)
        stamp = (*key, state.names_revision, getattr(self.bar, 'revision', 0), getattr(self.bar, 'reads', 0))
        if self._measured is not None and self._measured[:2] != key[:2]:
            self._measured, self._counts = None, Counts()  # another run: nothing of the last one stands
        if stamp == self._measured or (self._looking(state) and self._measured is not None):
            return self._counts
        from .monitor_tables import LiveSource
        from .tables import TableState, TableUnavailable
        source = LiveSource(self.controller, key, names=lambda: True, alive=lambda: self.scope.alive)
        try:
            await source.fetch(TableState(size=5))
        except TableUnavailable:  # asked again at the next poll; None is also "not measured" (nothing is marked asked)
            return self._counts if self.scope.alive and self._measured is not None else None
        if self.scope.alive:
            self._measured, self._counts = stamp, counts_of(source.names)
        return self._counts if self.scope.alive else None

    async def _after_reply(self):
        with self.holder.parent_slot:  # the dialog's context goes with it
            await self._poll()
