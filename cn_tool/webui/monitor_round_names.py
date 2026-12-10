"""Infoblox names on a saved round of the Monitor's History (ledger D-202): the checkbox of the Ping and the live
Monitor ("Add Infoblox names"), a line and two buttons above the round's table, and the table's two columns.

Ticked, the hosts of the round show the names their run recorded while it ran with names (``names='recorded'``: read
from the history file, nothing is asked of Infoblox). **Look up current names** asks Infoblox now with the names job
of the Ping and the Monitor (``request_names('history', round id)``: the worker reads the round's addresses, the job
keeps the answers in the session, nothing is written to the history), and the table then shows the session's names
(``names='current'``); **Show recorded names** goes back. A lookup that added nothing says why and leaves the recorded
names on screen. The box is off on every load and never stored; a run that recorded none shows a dash.

The page (``monitor.py``) calls ``draw`` above the round's table, ``names()`` and ``columns(base)`` when it builds the
table, ``answered`` with each page (``HistorySource.on_answer``), and ``follow`` from its poll. Words are here and in
``names_text``.
"""
from __future__ import annotations

from . import names_text, names_views
from .names_view_picker import ViewPicker, key_for

RECORDED, CURRENT = 'recorded', 'current'
LOOK_CURRENT = 'Look up current names'
SHOW_RECORDED = 'Show recorded names'
HELPER = ('Shows the Infoblox names recorded while this run ran with names. Look up current names asks Infoblox '
          'now; it may ask you to sign in.')
NOT_ADDED = 'Current names were not added'


def _of(names):
    return f"{names['known']:,} of {names['addresses']:,} {'address' if names['addresses'] == 1 else 'addresses'}"


def line(*, source, names, state, snapshot, said=''):
    """What the line beside the box says: the job while it runs, how the last one ended (``said``), and where the
    names on screen come from with how many of the round's addresses have one (``names``: the page's counts, None
    before the first page)."""
    if state and state.get('running'):
        done, total = snapshot.progress_completed, snapshot.progress_total
        own = snapshot.active_job_id == state.get('job_id') and type(done) is int and type(total) is int
        return f'{names_text.LOOKING} {done:,} of {total:,}' if own else names_text.LOOKING
    parts = [said] if said else []
    if names is not None:
        if source == CURRENT:
            parts.append(f'Current names from Infoblox for {_of(names)}.')
        else:
            where = names_text.from_view(names.get('view'))
            if names['known']:
                location = f', {where}' if where else ''
                parts.append(f'Names recorded while this run ran{location}, as of this round, for {_of(names)}.')
            else:
                parts.append(f"This run recorded no names for this round{' ' + where if where else ''}.")
    if snapshot is not None and snapshot.infoblox_configured is False:
        parts.append(names_text.NOT_SET_UP)
    elif snapshot is not None and names_text.busy(snapshot):
        parts.append(names_text.busy_line(snapshot))
    return ' '.join(parts)


def ended(state):
    """``(source, said)`` once the names job of ``state`` (``names_state('history')``) has ended: the current names
    when Infoblox answered for some address (a name or "no record"; a Stop keeps what came), with the reason it did
    not answer for every one; else the recorded names and why none came back (an error, a stop, a cancelled sign-in,
    a round that is gone, or every address failed: ``classify`` calls that 'partial', with nothing matched or missed)."""
    outcome = state.get('outcome') or {}
    added = (outcome.get('matched_count') or 0) + (outcome.get('miss_count') or 0)
    if not added or (names_text.nothing_added(state) and outcome.get('kind') != 'stopped'):
        if (outcome.get('details') or {}).get('ended') == 'gone':  # the round is no longer in the history
            return RECORDED, str(outcome.get('message') or '')
        return RECORDED, names_text.not_added(state, NOT_ADDED)
    return CURRENT, ' '.join(part for part in (names_text.reason(state), names_text.no_records_hint(state)) if part)


class RoundNames:
    """``redraw()`` builds the round's table again (an awaitable); ``poll`` is the page's poll, awaited after an
    answer of the sign-in dialog."""

    def __init__(self, controller, scope, *, redraw, poll):
        from .sign_in import SignInFlow
        self.controller, self.scope, self._redraw = controller, scope, redraw
        self.on, self.source = False, RECORDED
        self.round_id = self.counts = self.snapshot = self.watched = None
        self.said = ''
        self.view = self.stored_view = self.looked_view = self.requested_view = None
        self.box = self.text = self.look = self.back = self.stop = None
        self.sign_in = SignInFlow(
            controller, client=scope.client, after_reply=poll,
            fallback=lambda: [f'#{self.box.html_id}'] if self.box is not None else [],
            store=lambda: getattr(self.snapshot, 'credential_store', None) or {},
            restored=lambda: getattr(self.snapshot, 'saved_login_restored', False),
            active_job=lambda: controller.page_snapshot('monitor').state.active_job_id)
        scope.on_leave(self.sign_in.leave)
        self.picker = ViewPicker(controller, scope, tool='history', on_change=self._picked, sign_in_started=self.sign_in.started)

    # --- drawn by the page ---------------------------------------------------------------------------------------

    def draw(self, selected):
        """The box, the line and the buttons, for the round ``selected`` (the History's item, or None)."""
        from nicegui import ui
        round_id = (selected or {}).get('id')
        if round_id != self.round_id:  # another round: its own counts, and no word of the last round's lookup
            self.round_id, self.counts, self.said = round_id, None, ''
            self.source, self.watched = RECORDED, None
            self.view = self.stored_view = self.looked_view = self.requested_view = None
        with ui.element('div').classes('cn-monitor-toolbar') as group:
            group._props.update(role='group', **{'aria-label': names_text.GROUP})
            self.box = ui.checkbox(names_text.BOX, value=self.on, on_change=self._toggled)
            self.box._props.update({'data-round-names': 'box', 'title': HELPER})
            self.text = ui.label('').classes('cn-muted text-sm')
            self.text._props['data-round-names'] = 'line'
            self.box._props['aria-describedby'] = self.text.html_id
            self.picker.build()
            self.look = ui.button(LOOK_CURRENT, on_click=self._ask).props('outline dense no-caps')
            self.look._props['data-round-names'] = 'current'
            self.back = ui.button(SHOW_RECORDED, on_click=self._recorded).props('outline dense no-caps')
            self.back._props['data-round-names'] = 'recorded'
            self.stop = ui.button(names_text.STOP, on_click=self._stop).props('outline dense')
            self.stop._props.update({'aria-label': names_text.STOP_NAME, 'data-round-names': 'stop'})
        self._dress()

    def names(self):
        """The ``names`` of the round's pages: where its names come from, None while the box is off."""
        return self.source if self.on else None

    def names_view(self):
        return self.looked_view if self.source == CURRENT else None

    def columns(self, base):
        """``base`` (the round's columns) with Infoblox name and Description after Address while the box is ticked."""
        if not self.on:
            return base
        from .monitor_tables import NAME_COLUMNS
        at = next((index + 1 for index, column in enumerate(base) if column.key == 'address'), len(base))
        return tuple(base[:at]) + NAME_COLUMNS + tuple(base[at:])

    def answered(self, result, round_id=None):
        """A page of the round's table came: its counts of the round's names."""
        if (self.scope.alive and round_id in (None, self.round_id) and isinstance(result, dict)
                and (result.get('names') is not None or result.get('error'))):
            self.counts = result.get('names')
            if self.source == RECORDED and self.counts is not None:
                self.stored_view = self.counts.get('view')
                if self.view is None and self.stored_view is not None:
                    self.view = key_for(self.stored_view)
            self._dress()

    # --- the page's poll ----------------------------------------------------------------------------------------

    async def follow(self, state):
        """From the page's poll, with the session's snapshot (the names job is in the one-shot slot). Answers whether
        the page is still there."""
        if not self.scope.alive:
            return False
        self.snapshot = state
        asking = state.active_lookup_type == 'names' and (state.active_request or {}).get('names_for') == 'history'
        listing = state.active_lookup_type == 'views' and self.picker.job == state.active_job_id
        if asking or listing or self.sign_in.dialog is not None or self.sign_in.prompt is not None:
            await self.sign_in.follow()  # only a saved round's names job asks for a password from the History tab
            if not self.scope.alive:
                return False
        job = self.controller.names_state('history') if self.watched else None
        if job is not None and job.get('job_id') == self.watched and not job.get('running'):
            self.watched = None
            self.source, self.said = ended(job)
            if self.source == CURRENT:
                self.looked_view = job.get('view', self.requested_view)
                scope = names_text.view_line(job, self.looked_view)
                self.said = ' '.join(part for part in (self.said, scope) if part)
            if self.on:
                await self._redraw()
                if not self.scope.alive:
                    return False
        elif self.watched and (job is None or job.get('job_id') != self.watched) and state.active_job_id != self.watched:
            self.watched, self.said = None, f'{NOT_ADDED}.'  # the session lost it (the worker started again)
        self._dress()
        return True

    # --- what the user does: each handler asks ``scope.alive`` first, as every handler of the Monitor page -----------

    def _toggled(self, event):
        """The box changed. Decided in the call that brings the change, not in a task started for it: a poll that ran
        before such a task (``follow``, then ``_dress``) found the box unlike ``on`` and set it back, that change
        started a second task, and the two then undid each other without an end (the round's table drawn again and
        again, never read, the line empty and the box unticked as often as ticked). Only the table's redraw is left to
        be awaited (as ``SeriesPanel._toggled``)."""
        value = bool(event.value)
        if not self.scope.alive or value == self.on:
            return None
        self.on, self.counts, self.said = value, None, ''
        self._dress()
        return self._draw_again()

    async def _draw_again(self):
        if self.scope.alive:  # (a page left before the task ran draws nothing)
            await self._redraw()

    async def _ask(self):
        from .controller import NamesUnavailable
        choice = self._choice()
        if not self.scope.alive or self.round_id is None or choice is None:
            return
        view = names_views.payload_view(choice)
        try:
            job = self.controller.request_names('history', self.round_id, **({'view': view} if view is not None else {}))
        except NamesUnavailable:
            self.said = f'{NOT_ADDED}.'
        except RuntimeError as error:  # the slot was taken between the poll and the click
            self.said = str(error)
        else:
            self.watched, self.said, self.requested_view = job, '', view
            self.sign_in.started(job)
        self._dress()

    async def _recorded(self):
        if not self.scope.alive:
            return
        self.source, self.said = RECORDED, ''
        self._dress()
        await self._redraw()

    def _stop(self):
        if not self.scope.alive:  # (a page that was left stops no job of the session)
            return
        state = self.controller.names_state('history')
        if state and state.get('running'):
            self.controller.cancel(state['job_id'])

    def _choice(self):
        views = getattr(self.snapshot, 'network_views', None)
        return self.view if self.view is not None else key_for(views[0]) if views and len(views) == 1 else None

    def _picked(self, key):
        self.view = key
        self._dress()

    def _state(self):
        return self.controller.names_state('history') if self.snapshot is not None else None

    def _dress(self):
        elements = (self.box, self.text, self.look, self.back, self.stop)
        if any(element is None or element.is_deleted for element in elements):
            return
        snapshot, state = self.snapshot, self._state()
        running = bool(state and state.get('running'))
        if self.box.value != self.on:
            self.box.set_value(self.on)
        text = line(source=self.source, names=self.counts, state=state, snapshot=snapshot, said=self.said) if self.on else ''
        choice = self._choice()
        if self.on and choice is None and not running and self.counts is not None:
            text = f'{text} {names_text.CHOOSE_VIEW}.'.strip()
        listed = snapshot is not None and snapshot.infoblox_configured is not False
        self.picker.follow(snapshot, visible=self.on and listed, value=choice, stored=self.stored_view)
        if self.text.text != text:
            self.text.set_text(text)
        self.text.set_visibility(self.on)
        usable = (snapshot is not None and snapshot.infoblox_configured is not False and not names_text.busy(snapshot)
                  and self.round_id is not None and self.counts is not None and choice is not None)
        self.look.set_visibility(self.on and not running)
        self.look.set_enabled(usable)
        self.back.set_visibility(self.on and not running and self.source == CURRENT)
        self.stop.set_visibility(self.on and running)
