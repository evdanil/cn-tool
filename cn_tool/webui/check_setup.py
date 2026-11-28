"""Check setup on the pages: Settings' section and the setup card's list (plan, "R4-09 design note"; finding S13).

The worker runs the checks of ``cn doctor`` (``doctor.py``); ``SessionSnapshot.doctor_report`` is the latest answer.
The words are pure functions here; ``SettingsCheck`` draws Settings' **Check setup** section and ``CardChecks`` the
list of the setup card. Neither adds a live region: Settings says how a check ended in its own status line, and the
card's status line stays the page's one voice.
"""
from . import doctor, texts

TITLE = 'Check setup'
INTRO = ('Runs the checks of cn doctor with the settings this window uses now: the configuration, the credentials and, '
         'when Infoblox is set up, a sign-in and the grid. Saved changes are checked after Use the new settings now.')
CHECKING = 'Checking setup…'
STALE = 'The settings were reloaded since this check. Select Check setup again.'
CARD_LEAD = 'Check setup also found:'
STATUS_WORDS = {'ok': 'OK', 'warning': 'Warning', 'error': 'Error', 'off': 'Off', 'info': 'Info', 'skipped': 'Skipped'}
ICONS = {'ok': 'check_circle', 'warning': 'warning', 'error': 'error', 'off': 'remove_circle_outline', 'info': 'info',
         'skipped': 'skip_next'}
FAILING = ('error', 'warning')

CSS = '''
.cn-check-setup { gap:8px; }
.cn-check-setup h2 { margin:0; }
.cn-check-list { list-style:none; margin:0; padding:0; display:flex; flex-direction:column; gap:6px; width:100%; }
.cn-check-row { display:flex; flex-wrap:wrap; align-items:baseline; gap:4px 10px; min-width:0; overflow-wrap:anywhere; }
.cn-check-state { display:inline-flex; align-items:center; gap:4px; padding:1px 8px; border-radius:10px; font-weight:600;
  white-space:nowrap; border:1px solid var(--cn-line); background:var(--cn-chip-bg); color:var(--cn-ink); }
.cn-check-state .q-icon { font-size:1.1em; }
.cn-check-ok { color:var(--cn-ok-ink); border-color:var(--cn-ok-ink); background:var(--cn-ok-bg); }
.cn-check-error { color:var(--cn-error-ink); border-color:var(--cn-error-ink); background:var(--cn-problem-bg); }
.cn-check-warning { color:var(--cn-attention-ink); border-color:var(--cn-attention-line); background:var(--cn-attention-bg); }
.cn-check-name { font-weight:700; }
.cn-check-elapsed { display:inline-flex; gap:4px; flex-wrap:wrap; }
.cn-check-detail { color:var(--cn-ink); min-width:0; }
.cn-check-row .q-btn { min-height:32px; }
.cn-setup-check-list { margin-top:12px; }
.cn-setup-checks { margin:4px 0 0; padding-left:20px; }
.cn-setup-checks li { overflow-wrap:anywhere; }
@layer overrides { @media (forced-colors: active) { .cn-check-state { border:1px solid CanvasText; } } }
'''


def section_title(section):
    """The heading of a Settings section, as the page draws it."""
    from .settings_page import SECTION_TITLES
    return SECTION_TITLES.get(section, section.replace('_', ' ').title())


def settings_link(section):
    """The address that opens Settings at ``section`` (a switch inside the root; Settings reads ``section``)."""
    return f'/settings?section={section}' if section in doctor.SECTIONS else '/settings'


def link_text(section):
    return f'{section_title(section)} settings' if section in doctor.SECTIONS else 'Open Settings'


def failing(report):
    """The rows of an answered report that are an error or a warning, in cn doctor's order."""
    if not report or report.get('status') != 'done':
        return []
    return [row for row in report.get('checks') or [] if row.get('status') in FAILING]


def _counts(checks):
    errors = sum(row['status'] == 'error' for row in checks)
    warnings = sum(row['status'] == 'warning' for row in checks)
    if not errors and not warnings:
        return 'no errors or warnings'
    return ' and '.join(part for part in (texts.plural(errors, 'error') if errors else '',
                                          texts.plural(warnings, 'warning') if warnings else '') if part)


def summary(report):
    """The line above the list: when it was checked and what it found ("Checked at 10:34:05 UTC: 1 error and 2 warnings
    in 9 checks."), or why there is no list."""
    if not report:
        return ''
    if report.get('status') != 'done':
        return report.get('message') or doctor.FAILED
    checks = report.get('checks') or []
    return (f"Checked at {texts.utc_time(report.get('checked_at') or 0)}: {_counts(checks)} in "
            f"{texts.plural(len(checks), 'check')}.")


def announcement(report):
    """What Settings' status line says once the check this tab asked for has ended."""
    if not report:
        return ''
    if report.get('status') != 'done':
        return report.get('message') or doctor.FAILED
    return texts.sentence(f"Check setup found {_counts(report.get('checks') or [])}")


def stale(state, report):
    """Whether ``report`` describes settings this window no longer uses (a reload or Retry setup since)."""
    return bool(report) and state is not None and report.get('generation') != state.config_generation


class SettingsCheck:
    """Settings' **Check setup** section. ``status`` is the page's polite status line; ``open_section(section)`` opens
    a section of the page, scrolls to it and focuses its heading button."""

    def __init__(self, controller, scope, status, open_section):
        from nicegui import ui
        from .scope import add_once
        from .shell import since

        self.controller, self.scope, self.status, self.open_section = controller, scope, status, open_section
        self.asked = None  # the request this tab sent: only it is announced here
        self.drawn = object()
        add_once(scope.client, 'check-setup', css=CSS)
        with ui.element('section').classes('cn-settings-section cn-settings-body column cn-check-setup').mark(
                'check-setup') as self.root:
            with ui.element('h2') as heading:
                ui.label(TITLE)
            self.root.props(f'aria-labelledby={heading.html_id}')
            ui.label(INTRO).classes('cn-muted')
            with ui.row().classes('items-center gap-3'):
                self.button = ui.button(TITLE, on_click=self.run).props('outline no-caps').mark('check-setup-run')
                self.reason = ui.label('').classes('cn-muted cn-settings-empty').mark('check-setup-reason')
                with ui.element('span').classes('cn-muted cn-check-elapsed') as self.elapsed:
                    ui.label('Running for').tag = 'span'
                    self.clock = since()
                self.elapsed.set_visibility(False)
            self.summary = ui.label('').classes('cn-settings-empty').mark('check-setup-summary')
            self.stale = ui.label('').classes('cn-settings-warn cn-settings-empty').mark('check-setup-stale')
            self.list = ui.element('ul').classes('cn-check-list').mark('check-setup-list')
        self.update(controller.snapshot())

    def run(self):
        if not self.scope.alive or (self.controller.snapshot().doctor_pending and self.asked):
            return  # a click while this tab's check runs (the button says Checking…) starts nothing
        try:
            self.asked = self.controller.request_doctor()
        except RuntimeError as refusal:
            self.reason.set_text(str(refusal))
            return
        self.status.set_text(CHECKING)
        self.update(self.controller.snapshot())

    def update(self, state):
        from .shell import set_clock
        if state is None or not self.scope.alive:
            return
        pending = bool(state.doctor_pending)
        self.button.set_text('Checking…' if pending else TITLE)
        _attribute(self.button, 'aria-disabled', 'true' if pending else 'false')  # kept focusable while it runs
        set_clock(self.clock, state.doctor_started_at if pending else None)
        self.elapsed.set_visibility(pending)
        reason = '' if pending else doctor.unavailable(state)
        if self.reason.text != reason:
            self.reason.set_text(reason)
        self.button.set_enabled(not reason)
        report = state.doctor_report
        self.stale.set_text(STALE if stale(state, report) and not pending else '')
        key = (report or {}).get('request_id')
        if key == self.drawn:
            return
        self.drawn = key
        self.summary.set_text(summary(report))
        self._draw(report)
        if report and self.asked == key:
            self.asked = None
            self.status.set_text(announcement(report))

    def _draw(self, report):
        from nicegui import ui
        self.list.clear()
        if not report or report.get('status') != 'done':
            return
        with self.list:
            for row in report.get('checks') or []:
                with _item(ui, row).classes('cn-check-row'):
                    _state(ui, row['status'])
                    ui.label(row['name']).classes('cn-check-name')
                    ui.label(row['detail']).classes('cn-check-detail')
                    section = row['settings_section']
                    if row['status'] in FAILING and section in doctor.SECTIONS:
                        button = ui.button(link_text(section), on_click=lambda section=section: self.open_section(section))
                        button.props('flat dense no-caps').mark(f'check-setup-open-{section}')
                        _attribute(button, 'aria-label', f'{link_text(section)} for {row["name"]}')


def _state(ui, status):
    """A check's status as a word and an icon: never colour alone."""
    with ui.element('span').classes(f'cn-check-state cn-check-{status}'):
        ui.icon(ICONS[status]).props('aria-hidden=true')
        ui.label(STATUS_WORDS[status]).classes('cn-check-word').tag = 'span'


class CardChecks:
    """The setup card's list of the checks that fail, each with a link into Settings. It asks for a check once per
    settings generation when the card first shows; a refusal is silent (the card still says what to do)."""

    def __init__(self, controller):
        from nicegui import ui
        from .scope import add_once

        self.controller = controller
        self.asked_generation = None
        self.drawn = object()
        add_once(ui.context.client, 'check-setup', css=CSS)
        with ui.element('div').classes('cn-setup-check-list').mark('setup-checks') as self.root:
            self.lead = ui.label(CARD_LEAD)
            self.list = ui.element('ul').classes('cn-setup-checks')
        self.root.set_visibility(False)

    def update(self, state, shown):
        if not shown or state is None:
            return
        report = state.doctor_report
        current = report if report and report.get('generation') == state.config_generation else None
        if current is None and not state.doctor_pending and self.asked_generation != state.config_generation:
            try:
                self.controller.request_doctor()
            except RuntimeError:
                pass  # a lookup runs in another tab: asked again at a later poll, once it has finished
            else:
                self.asked_generation = state.config_generation
        key = (current or {}).get('request_id')
        if key == self.drawn:
            return
        self.drawn = key
        self._draw(failing(current))

    def _draw(self, rows):
        from nicegui import ui
        self.list.clear()
        self.root.set_visibility(bool(rows))
        with self.list:
            for row in rows:
                with _item(ui, row):
                    with ui.element('span'):
                        ui.label(f'{row["name"]} ({STATUS_WORDS[row["status"]].lower()}): ').classes(
                            'text-weight-bold').tag = 'span'
                        ui.label(row['detail']).tag = 'span'
                        ui.label(' ').tag = 'span'
                    section = row['settings_section']
                    link = ui.link(link_text(section), settings_link(section))
                    _attribute(link, 'aria-label', f'{link_text(section)} for {row["name"]}')


def _item(ui, row):
    """A list item marked with its check and status (as data: a ``.props`` string is parsed, so text never goes in)."""
    item = ui.element('li')
    item._props.update({'data-check': row['name'], 'data-status': row['status']})
    return item


def _attribute(element, name, value):
    if element.props.get(name) != value:
        element.props[name] = value
        element.update()
