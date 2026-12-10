"""The names bar (R4-08c/d): the checkbox "Add Infoblox names", one line of text beside it and at most one button.

One ``NamesBar`` for a page of a tool ('ping' or 'monitor'). The page builds it (``build``: the whole group, for
Ping; ``build_box`` and ``build_line`` for the Monitor, whose checkbox joins its live bar), calls ``follow`` from
its own poll and reads ``shown`` and ``version`` to draw its table. The bar has no timer and no listener of its own.

What it shows is ``names_text.bar_state`` of four inputs: the tab's choice (``names_text.Tab``), the session's
``names_state(tool)``, the snapshot, and the ``names_text.Counts`` of the result on screen (``measure``). ``ask`` is
the one place that starts a names job, and it reads the session's copy first: a result whose names are all known
is drawn without a request, whatever holds the one-shot slot (addendum 1.5, finding F4).

The line is plain text, the checkbox's description (``aria-describedby``), and **never a live region**: the end of
a job is said once by the page's own polite region (``say``); the bar says nothing at its start and nothing while
it runs. (The page's status line names the job while it runs, as it names every job: that is the shell's.)
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import replace

from . import names_text, names_views
from .check_setup import settings_link
from .names_view_picker import ViewPicker, key_for
from .names_text import Counts

CSS = '''
.cn-names-bar { display:flex; flex-wrap:wrap; align-items:center; gap:4px 12px; min-width:0; width:100%; }
/* The line shrinks and wraps inside its own box before anything else moves. */
.cn-names-text { flex:1 1 12em; min-width:0; overflow-wrap:anywhere; color:var(--cn-muted); }
.cn-names-line { display:flex; flex-wrap:wrap; align-items:center; gap:4px 12px; min-width:0; }
.cn-names-line:empty { display:none; }
'''


class NamesBar:
    """``measure`` is an async callable answering the ``Counts`` of the result on screen (None: the page was left);
    ``say(text)`` writes the page's one polite region; ``sign_in_started(job)`` tells the page's ``SignInFlow`` of a
    names job this tab started (its leave rule asks which tab started the job that asks for a password);
    ``fallback`` is a CSS selector for the focus when the whole bar goes under a focused button.

    ``revision`` moves when what this tool's table draws may have changed: a names job of this tool ended, or the
    session forgot its names. Another tool's names job does not move it. ``reads`` moves also when the user asks:
    a ``measure`` keyed on both reads the session's copy afresh then."""

    def __init__(self, controller, scope, tool, *, tab, measure, say=None, sign_in_started=None, fallback=''):
        self._fallback = fallback
        self.revision = self.reads = 0
        self._mark = None  # (the tool's names job, whether it runs, the settings' generation) as last seen
        self.controller, self.scope, self.tool, self.tab = controller, scope, tool, tab
        self._measure, self._say, self._sign_in_started = measure, say, sign_in_started
        self.result_job, self.counts, self.snapshot = None, Counts(), None
        self.shown = False  # whether the page draws names now (the box, and not while this tool's names job runs)
        self._watched = None  # the names job this page saw running: its end is said here
        self._state, self._state_revision = None, None  # names_state(tool), read again when names_revision moves
        self._note, self._noted_for = '', None
        self._drawn = None
        self._quiet = False
        self._run_view = None
        self.picker = ViewPicker(controller, scope, tool=tool, on_change=self._pick, sign_in_started=self._views_started)
        self.group = self.box = self.line = self.stop = self.action = self.link = None

    # --- drawing ------------------------------------------------------------------------------------------------

    def build(self):
        """The whole bar as one group: the checkbox, the line, the button."""
        from nicegui import ui
        with ui.element('div').classes('cn-names-bar') as group:
            self.build_box()
            self._build_line()
        self._named(group)
        group.set_visibility(False)  # until the first poll says there is a result to stand beside: no flash on load
        self.group = group
        return group

    def build_box(self):
        """The checkbox alone (the Monitor puts it into its live bar); ``build_line`` draws the rest."""
        from nicegui import ui
        self.scope.head_once('names-bar', css=CSS)
        self.box = ui.checkbox(names_text.BOX, value=self.tab.on, on_change=self._toggled)
        self.box._props['data-names-box'] = 'true'
        return self.box

    def build_line(self):
        """The line and the button as an element of their own, which takes no height while it has nothing to say."""
        from nicegui import ui
        with ui.element('div').classes('cn-names-line') as holder:
            self._build_line()
        self._named(holder)
        return holder

    @staticmethod
    def _named(element):
        element._props['role'] = 'group'
        element._props['aria-label'] = names_text.GROUP

    def _build_line(self):
        from nicegui import ui
        self.picker.build()
        self.line = ui.label('').classes('cn-names-text')
        self.line._props['data-names-line'] = 'true'
        self.box._props['aria-describedby'] = self.line.html_id  # the box says its state wherever it is focused
        self.stop = ui.button(names_text.STOP, on_click=self._stop_job).props('outline dense')
        self.stop._props['aria-label'] = names_text.STOP_NAME
        self.stop._props['data-names-stop'] = 'true'
        self.action = ui.button('', on_click=self._act).props('outline dense')
        self.action._props['data-names-action'] = 'true'
        self.link = ui.link(names_text.OPEN_SETTINGS, settings_link('api') if self.tool == 'monitor' else '/settings')
        self.link._props['data-names-settings'] = 'true'
        for element in (self.stop, self.action, self.link):
            element.set_visibility(False)

    async def _draw(self, bar, visible):
        key = (bar, visible)
        if key == self._drawn or self.box is None:
            return
        # A button that has the focus and is about to go, or to be disabled, hands it to the checkbox, never to the body.
        def usable(drawn, stop):
            return bool(drawn and drawn[1] and drawn[0].enabled and (drawn[0].button == names_text.STOP) == stop
                        and drawn[0].button)
        going = [element for element, stop in ((self.stop, True), (self.action, False))
                 if usable(self._drawn, stop) and not usable(key, stop)]
        if going:
            await self._hand_focus(going, visible)
            if not self.scope.alive:
                return
        self._drawn = key
        if self.group is not None:
            self.group.set_visibility(visible)
        self.box.set_enabled(bar.box)
        value = self.tab.on if bar.ticked is None else bar.ticked
        if self.box.value != value:
            self._quiet = True
            try:
                self.box.set_value(value)
            finally:
                self._quiet = False
        if bar.line is not None:
            self.line.set_text(bar.line if visible else '')
        stopping = bar.button == names_text.STOP
        self.stop.set_visibility(visible and stopping)
        self.stop.set_enabled(bar.enabled)
        acting = bar.button not in ('', names_text.STOP)
        if acting:
            self.action.set_text(bar.button)  # one element whose label changes: a focused button keeps the focus
        self.action.set_visibility(visible and acting)
        self.action.set_enabled(bar.enabled)
        self.link.set_visibility(visible and bar.link)

    async def _hand_focus(self, elements, visible=True):
        ids = json.dumps([element.html_id for element in elements])
        # The checkbox, or, when the whole bar goes (the result was cleared elsewhere), the page's fallback.
        target = (f'document.getElementById({json.dumps(self.box.html_id)})' if visible or not self._fallback
                  else f'document.querySelector({json.dumps(self._fallback)})')
        # The script is sent before the button goes, and on a loaded machine it can still arrive after: when no answer
        # came in time, the page goes on and hides the button, and an update is sent before a script that waits with
        # it. The browser has taken the focus from the hidden button by then, so the script also asks which element
        # lost the focus by going (results_first's cnFoldLost, cleared as soon as the focus is anywhere again).
        try:
            await asyncio.wait_for(self.scope.client.run_javascript(
                f'(() => {{ const active = document.activeElement, lost = window.cnFoldLost; '
                f'const held = (el) => !!el && {ids}.some(id => document.getElementById(id)?.contains(el)); '
                f'if (held(active) || ((!active || active === document.body) && held(lost))) '
                f'{target}?.focus({{preventScroll:true}}); return true; }})()', timeout=1), 2)
        except (TimeoutError, asyncio.TimeoutError, RuntimeError):  # distinct timeout classes on Python 3.10
            pass

    # --- the page's poll ----------------------------------------------------------------------------------------

    @property
    def version(self):
        """Moves when the page has to draw its table again for the names: the box, and the end of a names job."""
        return (self.shown, self.revision if self.shown else None)

    async def follow(self, snapshot, *, result_job, visible=True):
        """From the page's poll: ``snapshot`` is the session's, ``result_job`` the job of the result the page shows
        (None: none) and ``visible`` whether the bar has a result to stand beside."""
        if not self.scope.alive:
            return
        tab = self.tab
        state = self._read_state(snapshot)
        running = bool(state and state.get('running'))
        actual = getattr(snapshot, 'monitor_names_view', None) if self.tool == 'monitor' else None
        run_view = (result_job, actual)
        if self.tool == 'monitor' and run_view != self._run_view and not running:
            if actual is not None and actual != self.selected(snapshot):
                tab.view = key_for(actual)
            self._run_view = run_view
        mark = ((state or {}).get('job_id'), running, snapshot.config_generation)
        if mark != self._mark:
            if self._mark is not None and not running:
                self.revision += 1  # a names job of this tool ended, or the names were forgotten
            self._mark = mark
        counts = (await self._measure() if visible and result_job else None)
        if not self.scope.alive:
            return
        counts = counts or Counts()
        if result_job != self._noted_for:
            self._note, self._noted_for = '', result_job
        self.result_job, self.counts, self.snapshot = result_job, counts, snapshot
        if running:
            if self._watched != state['job_id']:
                self._watched = state['job_id']
                if tab.on and self._say:
                    self._say('')  # nothing is said at the start; the same sentence is news again at the end
        elif state and state.get('job_id') != tab.ended:
            tab.ended = state.get('job_id')
            if names_text.nothing_added(state):
                tab.auto = False  # nothing asks for a password by itself after a refusal or a cancel
            if (self._watched == state.get('job_id') and tab.on and visible and self._say
                    and state.get('for_job_id') == result_job):  # (a job for a result no longer on screen says nothing)
                self._say(names_text.said(state, counts))
        if counts.known:
            tab.generation = snapshot.config_generation
        forgotten = tab.generation is not None and tab.generation != snapshot.config_generation
        if not running:
            self.shown = tab.on and snapshot.infoblox_configured is not False
        elif not tab.on:
            self.shown = False
        if (visible and tab.on and tab.auto and not running and result_job in tab.started
                and result_job not in tab.asked):
            started = await self.ask(auto=True, force=self.tool == 'monitor' and tab.chosen)  # once for a result of a run this tab started
            if not self.scope.alive:
                return
            if started:
                self.shown = False  # what is known of the new result comes with the rest, in one update
            state = self._read_state(snapshot, again=True)
        shown_view = actual if actual is not None else self.selected(snapshot)
        last = state if state and not state.get('running') and state.get('for_job_id') == result_job else None
        measured = counts
        if last and shown_view != self.selected(snapshot) and names_text.nothing_added(last):
            # A refused switch leaves the old view's names on screen and permits a retry of the selected view.
            measured = Counts(counts.total)
        bar = names_text.bar_state(on=tab.on, state=state, snapshot=snapshot, counts=measured,
                                   result_job=result_job, forgotten=forgotten, note=self._note)
        if tab.on and bar.line and bar.row >= 5:
            hint = names_text.no_records_hint(last) if last and last.get('view') == shown_view else ''
            context = names_text.view_line(last, shown_view) if counts.known else ''
            bar = replace(bar, line=' '.join(part for part in (bar.line, context, hint) if part))
        self.picker.follow(snapshot, visible=visible and tab.on and bar.row not in (1, 3), value=tab.view)
        await self._draw(bar, visible)

    def _read_state(self, snapshot, again=False):
        """The session's ``names_state`` of this tool. It changes only when ``names_revision`` moves (a job starts or
        ends, the names are forgotten), so a poll that finds the revision it knows reads nothing."""
        if again or snapshot.names_revision != self._state_revision:
            self._state, self._state_revision = self.controller.names_state(self.tool), snapshot.names_revision
        return self._state

    @property
    def row(self):
        """The row of ``names_text.bar_state`` the bar shows now (None before its first draw)."""
        return self._drawn[0].row if self._drawn else None

    # --- what the user does -------------------------------------------------------------------------------------

    def started(self, job):
        """This tab started the run ``job`` of the tool: its result is looked up by itself while the box is ticked."""
        if job:
            names_text.remember(self.tab.started, job)
            if self.tool == 'monitor' and self.tab.on:
                views = self.tab.views_at_start
                views[job] = self.tab.view
                self.tab.views_at_start = {key: views[key] for key in self.tab.started if key in views}

    def _can_ask(self, auto):
        if not self.scope.alive:
            return False
        if auto and self.tool == 'monitor':
            # NiceGUI keeps the old client briefly after a reload or tab close.
            return self.tab.on and getattr(self.scope.client, 'has_socket_connection', True)
        return True

    async def ask(self, refresh=False, *, auto=False, force=False):
        """Look up the names of the result on screen: the one place that starts a names job.

        Nothing missing (and no ``refresh``): no job, the page draws from the session's copy. A busy slot: no
        call, the line says whose job it waits for. Else ``request_names``; None is "nothing left to ask"."""
        from .controller import NamesUnavailable
        job, tab = self.result_job, self.tab
        if not job or not self._can_ask(auto):
            return None
        if not auto:
            tab.auto = True
        self._note = ''
        self.reads += 1  # the user asks: what the session knows now, another tool's lookups included
        counts = await self._measure()
        if counts is None or not self._can_ask(auto):
            return None  # (not measured: the result is not marked as asked, so its one automatic lookup is still due)
        self.counts = counts
        needs_job = counts.missing or refresh or force
        if auto and needs_job and (self.snapshot is None or names_text.busy(self.snapshot)):
            return None
        names_text.remember(tab.asked, job)
        started = None
        if needs_job and self.snapshot is not None and not names_text.busy(self.snapshot):
            try:
                # A returned Monitor page can already be previewing a different draft by its first names poll.
                choice = tab.views_at_start.get(job, tab.view) if auto else tab.view
                view = names_views.payload_view(choice)
                options = {'view': view} if view is not None else {}
                started = self.controller.request_names(self.tool, job, refresh=refresh, **options)
            except NamesUnavailable:
                self._note = names_text.REPLACED
            except RuntimeError:  # the slot was taken between the poll and the click
                if auto:
                    tab.asked.remove(job)  # try once the slot is free
        if not started:
            self.revision += 1  # no job: the table is drawn again from what the session knows now
        if started:
            self._state_revision = None  # read again at the next poll, whatever revision that poll's snapshot has
            self._watched = started  # this page asked: it says how the job ended, however short the job was
            if self._say:
                self._say('')  # nothing is said at the start; the same sentence is news again at the end
            if self._sign_in_started is not None:
                self._sign_in_started(started)
        return started

    def _toggled(self, event):
        value = bool(event.value)
        if not self.scope.alive or self._quiet or value == self.tab.on:
            return None
        self.tab.on, self.tab.chosen = value, True
        return self.ask() if value else None  # record the tick before a poll can draw the previous value

    @property
    def requested_view(self):
        return names_views.payload_view(self.tab.view)

    def selected(self, snapshot):
        view = self.requested_view
        if view is None:
            return getattr(snapshot, 'default_view', None) or getattr(snapshot, 'configured_view', None) or None
        return view

    def _pick(self, key):
        if self.tab.view != key:
            self.tab.view, self.tab.view_chosen, self.tab.chosen = key, True, True
            return self.ask(force=True)
        return None

    def _views_started(self, job):
        self.tab.views_job = job
        if self._sign_in_started:
            self._sign_in_started(job)

    def listing(self, snapshot):
        return snapshot.active_lookup_type == 'views' and snapshot.active_job_id == self.tab.views_job

    async def _act(self):
        label = self._drawn[0].button if self._drawn else ''
        actual = getattr(self.snapshot, 'monitor_names_view', None)
        switching = self.tool == 'monitor' and actual is not None and actual != self.selected(self.snapshot)
        await self.ask(refresh=label == names_text.REFRESH, force=switching)

    def _stop_job(self):
        """Stop, at once and without a question: what was answered is kept, the rest is one click away (P12)."""
        state = self.controller.names_state(self.tool)
        if state and state.get('running'):
            self.controller.cancel(state['job_id'])
