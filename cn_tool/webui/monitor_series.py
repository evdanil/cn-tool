"""The Monitor's History: the runs of one saved target grouped by day (issue 228; design in
``docs/plans/webui-monitor-history-series.md``).

A Monitor started from cron leaves hundreds of one-round runs a day under one saved target. **Group by day**, a box at
the level that lists a target's runs, puts three ``cn_table``s in the place of that flat list:

- ``monitor-days``: one row a day (runs, rounds, hosts up, runs with hosts down and with a change), bounded by two
  date fields, narrowed by the group buttons **With a change** and **With hosts down**, with **View day**; a day
  holds the rounds that started in it, so a run that goes on past midnight is a run of both days;
- under it, for the day opened (or **All days together**: the whole date range), ``monitor-day-hosts``, every host's
  availability over the rounds as a strip of characters (**Hosts over time**), or ``monitor-day-runs``, the single
  runs with what each saw and **View rounds**.

The rows are the worker's (``ping_series``, the ``monitor_history`` kinds ``days``, ``timeline`` and ``day_runs``),
read a page at a time by ``SeriesSource``; nothing is kept here but the tab's arrangement (``SeriesState``, in
``monitor_state.MonitorTab``). The words and the rows are pure functions; NiceGUI is imported where the panel draws.
"""
import asyncio
from dataclasses import dataclass, field
from html import escape
from itertools import groupby

from cn_tool.utils import ping_series

from . import table_export
from .monitor_tables import ANY, BUSY_PAUSE, BUSY_RETRIES, WorkerPages, _STALE
from .monitor_text import HISTORY_UNAVAILABLE, history_error_message
from .tables import Column, Group, Page, RowAction, TableState, TableUnavailable, last_page, state_chip
from .texts import fmt_count, plural

AUTO_RUNS = 100   # a saved target with more runs than the flat list's largest page opens grouped by day
GROUPS = (Group('changed', 'With a change'), Group('down', 'With hosts down'))
LEGEND = 'Key: ! up, . down, ~ up and down, - no round or nothing known.'
GONE = 'This saved target is no longer in the history. Select Refresh history.'
TOO_LARGE = 'This saved target has too many hosts to read here.'
DATES_ORDER = 'From is after To: no day is in that range.'
PARTIAL_DAYS = 'The history is too large to read at once: older runs are not shown. Set To to an earlier day to see them.'
PARTIAL_HOSTS = 'Older rounds were not read: choose fewer days.'
STRIP_CLASSES = {'!': 'up', '.': 'down', '~': 'both', '-': 'none'}
STATE_WORDS = {'up': ('Up', 'ok'), 'down': ('Down', 'problem'), 'unknown': ('Not known', 'neutral')}
_UNITS = ((604800, 'week'), (86400, 'day'), (3600, 'hour'), (60, 'minute'))

CSS = '''
.cn-series { gap:8px; }
.cn-series-dates .q-field { width:11.5rem; }
.cn-series-detail { border-top:1px solid var(--cn-line); padding-top:12px; }
.cn-series-title:focus-visible { outline:2px solid var(--cn-focus); outline-offset:2px; }
.cn-strip { font-family:ui-monospace,monospace; font-size:var(--cn-text-small); white-space:pre; line-height:1.35; }
.cn-strip-group + .cn-strip-group { margin-left:3px; }
.cn-strip-up { color:var(--cn-ok-ink); background:var(--cn-ok-bg); }
.cn-strip-down { color:var(--cn-error-ink); background:var(--cn-problem-bg); font-weight:700; }
.cn-strip-both { color:var(--cn-attention-ink); background:var(--cn-attention-bg); }
.cn-strip-none { color:var(--cn-muted); }
'''

DAY_COLUMNS = (
    Column('day', 'Day', 'mono', sticky=True, sortable=False), Column('runs', 'Runs', sortable=False),
    Column('rounds', 'Rounds', sortable=False), Column('hosts', 'Hosts', sortable=False),
    Column('up', 'Hosts up', sortable=False), Column('down_runs', 'Runs with hosts down', sortable=False),
    Column('changed_runs', 'Runs with a change', sortable=False), Column('first', 'First round (UTC)', sortable=False),
    Column('last', 'Last round (UTC)', sortable=False), Column('open', 'Actions', 'action'),
)
RUN_COLUMNS = (
    Column('started', 'Started (UTC)', 'mono', sticky=True, sortable=False), Column('status', 'Status', 'state', sortable=False),
    Column('rounds', 'Rounds in these days', sortable=False), Column('interval', 'Interval', sortable=False),
    Column('up', 'Hosts up', sortable=False), Column('down', 'Hosts down', sortable=False),
    Column('changes', 'Changes', sortable=False), Column('open', 'Actions', 'action'),
)


def strip_html(row):
    """A host's strip as markup: a box for each group of slots (an hour, a day), in it a span for each run of equal
    characters; named as a picture by what it shows. The groups are set apart by a margin, not by a character."""
    groups = ''.join(
        '<span class="cn-strip-group">' + ''.join(
            f'<span class="cn-strip-{STRIP_CLASSES.get(char, "none")}">{escape(char * len(list(run)))}</span>'
            for char, run in groupby(part)) + '</span>'
        for part in (row.get('strip') or '').split(' ') if part)
    return f'<div class="cn-strip" role="img" aria-label="{escape(row.get("strip_label") or "", quote=True)}">{groups}</div>'


def state_html(row):
    return state_chip(*STATE_WORDS.get(row.get('state_key'), STATE_WORDS['unknown']))


# The strip is the second column and the table fits a desktop window without scrolling sideways: 96 slots at most
# (``ping_series.COLUMNS_MAX``) in the small size. Rounds up is in the strip's name and in the exported table.
HOST_COLUMNS = (
    Column('host', 'Target', 'mono', sticky=True, sortable=False),
    Column('strip', 'Over time (oldest first)', sortable=False, html=strip_html),
    Column('state', 'Latest round', sortable=False, html=state_html), Column('share', 'Up %', sortable=False),
    Column('down', 'Rounds down', sortable=False), Column('changes', 'Changes', sortable=False),
)
HOST_EXPORT = (Column('up', 'Rounds up'),)


# --- words and rows (pure) --------------------------------------------------------------------------------------------

def _stamp(value, clock_only=False):
    """``2026-11-25 10:39:50`` (UTC) or only its time of day; ``Unknown`` for a time the calendar has no name for."""
    text = ping_series.clock(value)
    return (text[11:] if clock_only else text) or 'Unknown'


def span_words(seconds, count=True):
    """A slot or a group of a strip in words: ``10 minutes``, ``1 hour``; without ``count`` a single one is ``hour``."""
    for size, unit in _UNITS:
        if seconds >= size and seconds % size == 0:
            number = seconds // size
            return unit if number == 1 and not count else plural(number, unit)
    return plural(int(seconds), 'second')


def range_title(since, until):
    """What a date range is called: the day, ``2026-11-01 to 2026-11-25``, ``All days``."""
    if since and since == until:
        return since
    if since and until:
        return f'{since} to {until}'
    return f'From {since}' if since else f'Up to {until}' if until else 'All days'


def day_row(item):
    """A day of the worker's ``days`` page as the table's row."""
    low, high = item.get('up_min', 0), item.get('up_max', 0)
    return dict(id=item['day'], day=(item['day'] or 'Unknown') + (' (partly read)' if item.get('partial') else ''),
                runs=fmt_count(item.get('runs', 0)), rounds=fmt_count(item.get('rounds', 0)),
                hosts=fmt_count(item.get('hosts', 0)),
                up=fmt_count(low) if low == high else f'{fmt_count(low)}–{fmt_count(high)}',
                down_runs=fmt_count(item.get('down_runs', 0)), changed_runs=fmt_count(item.get('changed_runs', 0)),
                first=_stamp(item.get('first'), True), last=_stamp(item.get('last'), True))


def run_row(item):
    """A run of the worker's ``day_runs`` page as the table's row; ``item`` is kept for View rounds."""
    every = item.get('interval')
    return dict(id=item['id'], started=_stamp(item.get('started')), status=str(item.get('status') or 'unknown').capitalize(),
                rounds=fmt_count(item.get('rounds', 0)), interval='One round' if every is None else f'{every:g}s',
                up=f"{fmt_count(item.get('up', 0))} of {fmt_count(item.get('hosts', 0))}" if item.get('rounds') else '',
                down=fmt_count(item.get('down', 0)) if item.get('rounds') else '',
                changes=fmt_count(item.get('changes', 0)), item=dict(item))


def strip_text(strip, per):
    """The strip with a space between every ``per`` characters (an hour, a day: the next unit up)."""
    if per < 2:
        return strip
    return ' '.join(strip[start:start + per] for start in range(0, len(strip), per))


def host_row(item, info):
    """A host of the worker's ``timeline`` page as the table's row; ``info`` is the answer's ``series``."""
    up, down, rounds = item.get('up', 0), item.get('down', 0), (info or {}).get('rounds', 0)
    slot, group = (info or {}).get('slot') or 0, (info or {}).get('group') or 0
    known = up + down
    label = (f"Up in {fmt_count(up)} of {plural(rounds, 'round')}, down in {fmt_count(down)}; "
             f"{plural(item.get('changes', 0), 'change')}.")
    return dict(id=item.get('index'), host=item.get('host', ''), state=STATE_WORDS.get(item.get('state'), STATE_WORDS['unknown'])[0],
                state_key=item.get('state'), share=f'{100 * up / known:.1f}%' if known else '',
                up=fmt_count(up), down=fmt_count(down), changes=fmt_count(item.get('changes', 0)),
                strip=strip_text(item.get('strip') or '', group // slot if slot else 0), strip_label=label)


def days_note(info):
    """The line above the day table: what was read, and that a large history was not read whole."""
    if not info:
        return ''
    text = f"{plural(info.get('runs', 0), 'run')}, {plural(info.get('rounds', 0), 'round')}."
    return f'{text} {PARTIAL_DAYS}' if info.get('partial') else text


def runs_note(info):
    """The line above a day's runs: what was read, and that a large history was not read whole."""
    if not info:
        return ''
    text = f"{plural(info.get('runs', 0), 'run')} with {plural(info.get('rounds', 0), 'round')} in these days."
    return f'{text} {PARTIAL_DAYS}' if info.get('partial') else text


def strip_note(info):
    """The line above the hosts' table: the rounds read and what a character of the strips is."""
    if not info:
        return ''
    rounds = f"{plural(info.get('rounds', 0), 'round')} of {plural(info.get('runs', 0), 'run')}."
    if not info.get('columns') or not info.get('slot'):
        return rounds
    text = (f"{rounds} Each character is {span_words(info['slot'])}, from {_stamp(info.get('start'))[:16]} UTC; "
            f"a gap every {span_words(info.get('group') or 0, count=False)}. {LEGEND}")
    return f'{text} {PARTIAL_HOSTS}' if info.get('partial') else text


# --- the tab's arrangement and the source -----------------------------------------------------------------------------

@dataclass
class SeriesState:
    """What a tab keeps of Group by day (in ``MonitorTab``): never a result."""
    on: object = None                 # the user's choice in this tab; None: not chosen (it ticks itself, ``AUTO_RUNS``)
    auto: object = None               # the saved target the box ticked itself for
    decided: object = None            # the saved target whose first count of runs was seen: it decides once
    parent: object = None             # the saved target the rest belongs to
    generation: object = None         # the settings generation it was taken under
    since: str = ''
    until: str = ''
    opened: object = None             # the days open under the table: (since, until), ('', '') for all of them
    view: str = 'hosts'               # what the open days show: 'hosts' (over time) or 'runs'
    days: TableState = field(default_factory=TableState)
    hosts: TableState = field(default_factory=TableState)
    runs: TableState = field(default_factory=TableState)

    def active(self, parent):
        return parent is not None and (bool(self.on) if self.on is not None else self.auto == parent)

    def target(self, parent, generation):
        """The runs of ``parent`` are on screen: another saved target, or other settings, start plain."""
        if parent is not None and generation != self.generation:
            self.auto = self.decided = None  # other settings: maybe another history file, where the id is another target
        if parent is not None and (parent != self.parent or generation != self.generation):
            self.parent, self.generation, self.since, self.until, self.opened = parent, generation, '', '', None
            for state in (self.days, self.hosts, self.runs):
                state.query, state.group = '', 'all'
                state.first_page()


class SeriesSource(WorkerPages):
    """The pages of one of the series kinds for a saved target: ``dates()`` gives the range (two days or None). Pages
    are addressed by their number (``seekable``): the worker folds the range and slices it. ``info`` is the ``series``
    of the last answer drawn."""
    seekable = True

    def __init__(self, controller, kind, parent, dates, **kwargs):
        super().__init__(controller, **kwargs)
        self.kind, self.parent, self.dates, self.info = kind, parent, dates, None

    def row(self, item):
        return day_row(item) if self.kind == 'days' else run_row(item) if self.kind == 'day_runs' else host_row(item, self.info)

    def _ask(self, offset, limit, state):
        since, until = self.dates()
        try:
            return self.controller.request_monitor_history(
                self.kind, self.parent, f'o{offset}' if offset else None, limit, '', False, state.group, ANY, state.query,
                since=since or None, until=until or None)
        except (AttributeError, RuntimeError, ValueError, TypeError):
            raise TableUnavailable(HISTORY_UNAVAILABLE) from None

    @staticmethod
    def _problem(error):
        return {'expired': GONE, 'too_large': TOO_LARGE}.get(error) or history_error_message(error)

    async def fetch(self, state, cursor=None):
        self._newest += 1
        token = self._newest
        limit = table_export.page_limit(state.size)
        offset, retries = state.page * limit, 0
        since, until = self.dates()
        if since and until and since > until:  # no day is in a range backwards (the line under the dates says so)
            self.info = {}
            return Page([], total=0, offset=0, counts=dict.fromkeys(('all', 'changed', 'down'), 0), unfiltered=0)
        while True:
            query = self._ask(offset, limit, state)
            result = await self._answer(query, self.controller.monitor_history_page,
                                        self.controller.release_monitor_history_page, lambda: token != self._newest)
            if result is _STALE:
                raise TableUnavailable('')
            error = result.get('error')
            if error and str(error).startswith('History reader is busy') and retries < BUSY_RETRIES:
                retries += 1
                await asyncio.sleep(BUSY_PAUSE * retries)
                if not self.alive():
                    raise TableUnavailable('')
                continue
            if error:
                raise TableUnavailable(self._problem(error))
            items, total = result.get('items') or [], result.get('total')
            if not items and offset and total:  # fewer rows than when the page was chosen: the last page
                offset = last_page(total, state.size) * limit
                continue
            self.info = result.get('series') or {}
            counts = dict(self.info.get('counts') or {})
            return Page([self.row(item) for item in items], total=total, offset=offset, counts=counts,
                        unfiltered=self.info.get('rows'), next=state.page + 1 if result.get('next_cursor') else None)

    async def all_rows(self, state):
        def read(result):
            error = result.get('error')
            if error and str(error).startswith('History reader is busy'):
                return 'busy', str(error)
            if error:
                return 'error', self._problem(error)
            following, info = result.get('next_cursor'), result.get('series') or {}
            return ('rows', [(day_row(item) if self.kind == 'days' else run_row(item) if self.kind == 'day_runs'
                              else host_row(item, info)) for item in result.get('items') or []],
                    int(following[1:]) if following else None, result.get('total'))
        return await self._walk(0, lambda offset: self._ask(offset, table_export.MAX_PAGE_ROWS, state),
                                self.controller.monitor_history_page, self.controller.release_monitor_history_page, read)


# --- the panel --------------------------------------------------------------------------------------------------------

class SeriesPanel:
    """Group by day on the Monitor's History. ``state`` is the tab's ``SeriesState``; ``alive()`` is false once the
    page is left; ``generation()`` is the settings generation the page shows; ``open_run(row)`` opens a run's rounds
    as the flat list does; ``reload()`` reads History again (the flat list, when the box is unticked). ``draw()``
    builds the box where it is called and ``flat()`` the column that holds the flat list; ``show(parent)`` says which
    saved target's runs are on screen (None: none), reads them again and answers whether the days stand in the flat
    list's place (the page then does not read the flat list); ``offer(total)`` is the flat list's count of runs, by
    which the box ticks itself."""

    def __init__(self, controller, scope, state, *, alive, generation, open_run, reload, select_runs):
        self.controller, self.scope, self.state = controller, scope, state
        self.alive, self.generation, self.open_run, self.reload = alive, generation, open_run, reload
        self.select_runs = select_runs
        self.parent = None
        self._flat = self._region = self._box = self._body = self._detail = self._view = None
        self._days = self._runs = self._table = self._error = self._drawn = None
        self._buttons = {}

    # --- building ----------------------------------------------------------------------------------------------

    def flat(self):
        from nicegui import ui
        self._flat = ui.column().classes('w-full')
        return self._flat

    def draw(self):
        from nicegui import ui
        self.scope.head_once('monitor-series', css=CSS)
        self._client = ui.context.client
        with ui.column().classes('w-full cn-series').props('role=region aria-label="Group by day"') as self._region:
            with ui.row().classes('cn-monitor-toolbar'):
                self._box = ui.checkbox('Group by day', value=False, on_change=self._toggled)
                self._box._props['data-monitor-series'] = 'toggle'
                self._select_runs = ui.button('Select runs', on_click=self.select_runs).props('outline dense no-caps')
            self._body = ui.column().classes('w-full cn-series')
        self._region.set_visibility(False)
        self._drawn = None

    def _source(self, kind, dates):
        parent = self.parent
        return SeriesSource(self.controller, kind, parent, dates, generation=self.generation(),
                            alive=lambda: self.alive() and self.parent == parent and self.state.active(parent))

    # --- what is on screen -------------------------------------------------------------------------------------

    def show(self, parent):
        self.parent = parent
        self.state.target(parent, self.generation())
        if self._region is None or self._region.is_deleted:
            return False
        self._region.set_visibility(parent is not None)
        self._sync()
        return self.state.active(parent)

    def offer(self, total):
        """The flat list's count of runs. The first one after the tab came to a saved target decides whether the box
        ticks itself; a later count (the history grew while the reader was in the list) changes nothing."""
        state = self.state
        if self.parent is None or type(total) is not int or state.decided == self.parent:
            return
        state.decided = self.parent
        if state.on is None and total > AUTO_RUNS:
            state.auto = self.parent
            self._sync()

    def _sync(self):
        """The box, the day table and the flat list follow the state; the day table is read again."""
        active = self.state.active(self.parent)
        if self._flat is not None:
            self._flat.set_visibility(not active)
        self._select_runs.set_visibility(active)
        if bool(self._box.value) != active:
            self._box.set_value(active)  # ``_toggled`` sees no change of the state and does nothing
        drawing = (self.parent, self.generation()) if active else None
        if drawing is not None and drawing == self._drawn and not self._body.is_deleted:
            # The days that are on screen stay as they are, and their tables are read again (Refresh history). Drawn
            # again, the dates and Clear dates are new elements, and a change or a click on the old one, sent before
            # the browser has the new, names an element that is gone: the dates stayed when they were cleared just
            # after History was read again.
            self._error.set_text(DATES_ORDER if self._bad_dates() else '')
            self.scope.task(self._read_again(), name='monitor-series-read')
            return
        self._drawn = None
        self._body.clear()
        self._days = self._runs = self._table = self._detail = self._view = None
        if active:
            with self._body:
                self._draw_body()
            self._drawn = drawing

    async def _read_again(self):
        """The day table, then the table of the open days (the one that is there by then)."""
        if self._days is not None:
            await self._days.refresh()
        if self._table is not None and self.alive():
            await self._table.refresh()

    def _toggled(self, event):
        """The box changed. Decided in the call that brings the change, not in a task started for it: a ``show()`` or
        an ``offer()`` that ran before such a task found the box unlike the state and set it back, that change started
        a second task, and the two then undid each other without an end (the box ticked itself again, the days and
        the flat list were drawn in turn). Only the read of the flat list is left to be awaited."""
        if not self.alive() or self.parent is None or bool(event.value) == self.state.active(self.parent):
            return None
        self.state.on = bool(event.value)
        self._sync()
        return None if self.state.on else self.reload()  # the flat list was not read while the days took its place

    def _dates(self):
        return self.state.since, self.state.until

    def _draw_body(self):
        from nicegui import ui
        from .tables import cn_table
        state = self.state
        with ui.row().classes('cn-monitor-toolbar cn-series-dates').props('role=group aria-label="Days shown"'):
            for key, label in (('since', 'From (UTC)'), ('until', 'To (UTC)')):
                box = ui.input(label, value=getattr(state, key),
                               on_change=lambda event, key=key: self._date_changed(key, event)).props('type=date dense outlined stack-label')
                box._props['data-monitor-series'] = key
                self._buttons[key] = box
            ui.button('Clear dates', on_click=self._clear_dates).props('flat dense no-caps')._props['data-monitor-series'] = 'clear'
            ui.button('All days together', on_click=self._open_all).props(
                'outline dense no-caps')._props['data-monitor-series'] = 'together'
        self._error = ui.label(DATES_ORDER if self._bad_dates() else '').props('role=alert').classes('text-negative')
        source = self._source('days', self._dates)
        self._days = cn_table(
            name='monitor-days', label='Runs by day', columns=DAY_COLUMNS, source=source, state=state.days, groups=GROUPS,
            row_action=RowAction('View day', self._open_day, name=lambda row: f"View day {row['id']}"),
            empty='No runs in these days.', intro=lambda _: days_note(source.info))
        self._detail = ui.column().classes('w-full cn-series cn-series-detail')
        self._detail.set_visibility(state.opened is not None)
        if state.opened is not None:
            with self._detail:
                self._draw_detail()

    def _bad_dates(self):
        return bool(self.state.since and self.state.until and self.state.since > self.state.until)

    async def _date_changed(self, key, event):
        from cn_tool.utils.ping_series import valid_day
        value = event.value if isinstance(event.value, str) else ''
        if not self.alive() or value == getattr(self.state, key) or not valid_day(value or None):
            return
        setattr(self.state, key, value)
        await self._dates_moved()

    async def _clear_dates(self):
        if not self.alive() or not (self.state.since or self.state.until):
            return
        self.state.since = self.state.until = ''
        for key in ('since', 'until'):
            self._buttons[key].set_value('')
        await self._dates_moved()

    async def _dates_moved(self):
        self._error.set_text(DATES_ORDER if self._bad_dates() else '')
        if self._days is not None:
            await self._days.apply(page=0)

    # --- the days opened ---------------------------------------------------------------------------------------

    async def _open_day(self, day):
        self._open(day, day)

    def _open_all(self):
        if not self._bad_dates():  # a range backwards holds no day: the line under the dates says so
            self._open(self.state.since, self.state.until)

    def _open(self, since, until):
        if not self.alive() or self._detail is None:
            return
        state = self.state
        if state.opened != (since, until):
            state.hosts.first_page()
            state.runs.first_page()
        state.opened = (since, until)
        self._detail.clear()
        self._detail.set_visibility(True)
        with self._detail:
            self._draw_detail()
        self._focus('[data-monitor-series="title"]')

    def _close(self):
        opened, self.state.opened = self.state.opened, None
        if self._detail is None or not self.alive():
            return
        self._detail.clear()
        self._detail.set_visibility(False)
        self._runs = self._table = self._view = None
        day = opened[0] if opened and opened[0] and opened[0] == opened[1] else None
        self._focus(f'[data-cn-table="monitor-days"] [data-row-action="{day}"]' if day else '[data-monitor-series="together"]',
                    '[data-monitor-series="together"]')

    def _focus(self, selector, fallback='[data-monitor-series="toggle"] input'):
        import json
        self._client.run_javascript(
            f'(() => {{ const found = document.querySelector({json.dumps(selector)}) || document.querySelector({json.dumps(fallback)});'
            ' found?.focus(); found?.scrollIntoView({block:"nearest"}); })()')

    def _draw_detail(self):
        from nicegui import ui
        since, until = self.state.opened
        self._title_text = range_title(since, until)
        with ui.row().classes('cn-monitor-toolbar'):
            title = ui.label(self._title_text).props('role=heading aria-level=2 tabindex=-1').classes(
                'text-subtitle1 text-weight-bold grow cn-series-title')
            title._props['data-monitor-series'] = 'title'
            with ui.element('div').props('role=group aria-label="What these days show"').classes('cn-table-groups'):
                for key, label in (('hosts', 'Hosts over time'), ('runs', 'Runs')):
                    button = ui.element('button').props('type=button').classes('cn-group-button')
                    button._text = label
                    button._props['data-monitor-series'] = 'view-' + key
                    button._props['aria-pressed'] = 'true' if self.state.view == key else 'false'
                    button.on('click', lambda _, key=key: self._choose(key))
                    self._buttons['view-' + key] = button
            ui.button('Close', on_click=self._close).props('flat dense no-caps')._props['data-monitor-series'] = 'close'
        self._view = ui.column().classes('w-full cn-series')
        with self._view:
            self._draw_view()

    def _choose(self, view):
        if view == self.state.view or self._view is None or not self.alive():
            return
        self.state.view = view
        for key in ('hosts', 'runs'):
            button = self._buttons['view-' + key]
            button._props['aria-pressed'] = 'true' if key == view else 'false'
            button.update()
        self._view.clear()
        with self._view:
            self._draw_view()

    def _draw_view(self):
        from .tables import cn_table
        opened = self.state.opened
        if self.state.view == 'runs':
            runs = self._source('day_runs', lambda: opened)
            self._runs = self._table = cn_table(
                name='monitor-day-runs', label=f'Runs, {self._title_text}', columns=RUN_COLUMNS,
                source=runs, state=self.state.runs, groups=GROUPS, intro=lambda _: runs_note(runs.info),
                row_action=RowAction('View rounds', self._view_rounds,
                                     name=lambda row: f"View rounds of the run started {row['started']} UTC"),
                empty='No runs in these days.')
            return
        source = self._source('timeline', lambda: opened)
        self._table = cn_table(
            name='monitor-day-hosts', label=f'Hosts over time, {self._title_text}', columns=HOST_COLUMNS,
            source=source, state=self.state.hosts,
            groups=(Group('changed', 'With a change'), Group('down', 'With rounds down')),
            empty='No hosts.', intro=lambda _: strip_note(source.info), export_extra=HOST_EXPORT)

    async def _view_rounds(self, run_id):
        rows = self._runs.page.rows if self._runs is not None and self._runs.page is not None else []
        row = next((row for row in rows if str(row.get('id')) == run_id), None)
        if row is not None and self.alive():
            await self.open_run(dict(row['item'], request_id=self.parent))
