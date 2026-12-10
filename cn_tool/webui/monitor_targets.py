"""The Monitor's History tables (ledger D-201): the sortable header of the saved targets and of the runs, a saved
target's row (its description and the counts of its rounds beside its targets), and Get descriptions, which asks
Infoblox for the description of every saved target's subnets and saves it with the target.

``monitor.py`` must not grow: it calls ``table_head``, ``request_row`` and a ``TargetDescriptions`` (``draw`` above the
list of saved targets, ``follow`` from its poll). The words are ``monitor_text``'s.
"""
from . import names_text, texts
from .monitor_text import NOT_KNOWN, REQUEST_COLUMNS, RUN_COLUMNS, TARGET_COUNTS_MEANING, request_cells

BUTTON = 'Get descriptions'
HELPER = ('Asks Infoblox for the description of each saved target’s subnets and keeps it with the target. '
          'It may ask you to sign in.')
LOOKING = 'Getting descriptions from Infoblox…'
GONE = 'Getting descriptions ended without an answer. Try again.'
_WAIT = 'Descriptions can be got when it has finished.'


def table_head(kind, current, sort, *, selecting=False):
    """The header row of the saved targets (``kind`` 'requests') or of the runs: a sort button in each column (its
    name says the direction of the current sort) and Actions. ``current`` is the view's ``sort`` and ``descending``,
    ``sort(column)`` what a button does."""
    from nicegui import ui
    columns, what = (REQUEST_COLUMNS, 'saved targets') if kind == 'requests' else (RUN_COLUMNS, 'runs')
    with ui.element('thead'), ui.element('tr'):
        if selecting:
            ui.element('th').props(f'scope=col aria-label="Mark {what} for deletion"')
        for label, column in columns:
            with ui.element('th').props('scope=col') as header:
                if current['sort'] == column:
                    header._props['aria-sort'] = 'descending' if current['descending'] else 'ascending'
                button = ui.button(label, on_click=lambda _, value=column: sort(value)).props('flat dense')
                button._props['aria-label'] = f'Sort {what} by {label}' + (
                    (', descending' if current['descending'] else ', ascending') if current['sort'] == column else '')
                button._props['data-monitor-history'] = 'sort-' + column
        with ui.element('th').props('scope=col'):
            ui.label('Actions')


def request_row(item):
    """The cells of a saved target before its actions. A cell's whole text is its title, set as a property: a
    description is Infoblox's text and never goes into a props string."""
    from nicegui import ui
    for text in request_cells(item):
        with ui.element('td'):
            label = ui.label(text)
            if text != NOT_KNOWN:
                label._props['title'] = text


def _busy_line(snapshot):
    """Why Get descriptions cannot start now: whose job holds the one-shot slot."""
    if snapshot.active_job_id or snapshot.phase != 'ready':
        name = texts.JOB_NAMES.get(snapshot.active_lookup_type)
        return f"{f'{name} is running.' if name else 'Another lookup is running.'} {_WAIT}"
    if getattr(snapshot, 'doctor_pending', False):
        return f'Check setup is running. {_WAIT}'
    return f'The report is being deleted. {_WAIT}'


class TargetDescriptions:
    """Get descriptions, above the list of saved targets. ``reload()`` reads the list again when it is on screen (an
    awaitable, or None); ``poll`` is the page's poll, awaited after an answer of the sign-in dialog."""

    def __init__(self, controller, scope, *, reload, poll):
        from .sign_in import SignInFlow
        self.controller, self.scope, self._reload = controller, scope, reload
        self.snapshot = self.button = self.line = None
        self.said = ''  # how the last job this tab started ended, kept while the History tab is drawn again
        self.watched = None  # the job this tab started, until its end is said
        # The lookup pages' dialog; the focus goes back to the button.
        self.sign_in = SignInFlow(
            controller, client=scope.client,
            fallback=lambda: [f'#{self.button.html_id}'] if self.button is not None else [],
            store=lambda: getattr(self.snapshot, 'credential_store', None) or {},
            restored=lambda: getattr(self.snapshot, 'saved_login_restored', False), after_reply=poll,
            active_job=lambda: controller.page_snapshot('monitor').state.active_job_id)
        scope.on_leave(self.sign_in.leave)

    def draw(self):
        """The button, the line beside it (what it does, why it waits, or how it ended) and what the counts mean."""
        from nicegui import ui
        with ui.element('div').classes('cn-monitor-toolbar'):
            self.button = ui.button(BUTTON, on_click=self.ask).props('outline dense no-caps')
            self.button._props['data-monitor-history'] = 'descriptions'
            self.line = ui.label('').props('role=status').classes('cn-muted text-sm')
            self.button._props['aria-describedby'] = self.line.html_id  # (a disabled button takes no focus: the line is visible)
        ui.label(TARGET_COUNTS_MEANING).classes('cn-muted text-sm')
        self._dress()

    def _text(self):
        snapshot = self.snapshot
        if self.watched:
            return LOOKING
        if self.said:
            return self.said
        if snapshot is not None and snapshot.infoblox_configured is False:
            return names_text.NOT_SET_UP
        if snapshot is not None and names_text.busy(snapshot):
            return _busy_line(snapshot)
        return HELPER

    def _dress(self):
        button, line = self.button, self.line
        if button is None or button.is_deleted or line is None or line.is_deleted:
            return
        snapshot = self.snapshot
        usable = (snapshot is not None and not self.watched and snapshot.infoblox_configured is not False
                  and not names_text.busy(snapshot))
        if button.enabled != usable:
            button.set_enabled(usable)
        text = self._text()
        if line.text != text:
            line.set_text(text)

    async def ask(self):
        """Start the job: the one place that asks for it."""
        if not self.scope.alive or self.snapshot is None:
            return
        try:
            job = self.controller.request_descriptions()
        except RuntimeError as error:  # the slot was taken between the poll and the click: said, not raised
            self.said = str(error)
        else:
            self.watched, self.said = job, ''
            self.sign_in.started(job)
        self._dress()

    async def follow(self, state):
        """From the page's poll, with the session's snapshot (the job is in the one-shot slot). Answers whether the
        page is still there."""
        self.snapshot = state
        if state.active_lookup_type == 'descriptions' or self.sign_in.dialog is not None or self.sign_in.prompt is not None:
            await self.sign_in.follow()  # only Get descriptions asks for a password from the History tab
            if not self.scope.alive:
                return False
        if self.watched:
            ended = self.controller.descriptions_state()
            if ended is not None and ended['job_id'] == self.watched and not ended['running']:
                self.watched, self.said = None, str(ended['outcome'].get('message') or '')
                reading = self._reload()
                if reading is not None:
                    await reading
                if not self.scope.alive:
                    return False
            elif (ended is None or ended['job_id'] != self.watched) and state.active_job_id != self.watched:
                self.watched, self.said = None, GONE  # the session lost it (the worker started again)
        self._dress()
        return True
