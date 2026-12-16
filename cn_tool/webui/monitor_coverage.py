"""Show Available and its download on a saved Monitor target."""
from typing import NamedTuple, Callable

from . import monitor_tables
from .monitor_live_map import set_changed
from .monitor_text import (
    COVERAGE_TITLE, COVERAGE_MEANING, coverage_defaults, coverage_download_note,
    coverage_summary_line, coverage_notices,
)
from .tables import TableState, cn_table


class CoveragePanel(NamedTuple):
    draw: Callable
    draw_body: Callable
    reset: Callable
    sync_download: Callable
    release_download: Callable


def coverage_panel(controller, history, latest, alive, focus_coverage):
    """Bind the table and download controls to this tab's history and settings generation."""
    from nicegui import ui

    # --- Show Available: every IP of the saved target on screen, with whether it ever replied ---------------------
    def release_coverage_download():
        """Give up the Unseen export in flight: the controller drops its late answer and removes its file."""
        if latest['coverage_download']:
            controller.release_report_request(latest['coverage_download'])
        latest['coverage_download'] = None

    def reset_coverage():
        """Box off, nothing read, nothing left to show: what a new target line, or leaving the line, leaves behind."""
        release_coverage_download()
        latest.update(coverage_defaults(), coverage_state=TableState())

    async def toggle_coverage(event):
        if bool(event.value) == latest['coverage_on']:
            return
        if event.value:
            latest['coverage_on'] = True
        else:
            reset_coverage()
        await draw_coverage_body.refresh()
        if alive():
            focus_coverage('toggle')

    def sync_coverage_download():
        """The download button, what its file holds and its error follow the state, without redrawing the table."""
        button, label = latest.get('coverage_download_button'), latest.get('coverage_download_label')
        if button is None or button.is_deleted:
            return
        page = latest['coverage_page'] or {}
        unseen = 0 if page.get('error') else (page.get('counts') or {}).get('unseen', 0)
        button.set_enabled(unseen > 0 and latest['coverage_download'] is None)
        note = coverage_download_note(page)
        latest['coverage_download_note'].set_text(note)
        latest['coverage_download_note'].set_visibility(bool(note))
        set_changed(label, latest['coverage_download_error'])

    def coverage_answered(result):
        """A page of the table came: its summary line, its silent subnets and the download follow it."""
        latest['coverage_page'] = result
        summary = latest.get('coverage_summary')
        if summary is None or summary.is_deleted:
            return
        if result.get('error'):
            set_changed(summary, '')
        else:
            set_changed(summary, coverage_summary_line(result['summary']))
            lines = coverage_notices(result['summary'])
            notices = latest['coverage_notices']
            if [child.text for child in notices] != lines:
                notices.clear()
                with notices:  # one live region with a line for each subnet: one update, not sixty-four
                    for line in lines:
                        ui.label(line)
            notices.set_visibility(bool(lines))
        sync_coverage_download()

    def download_coverage():
        if latest['coverage_download'] or latest['coverage_parent'] is None or not alive():
            return
        latest['coverage_download_error'] = ''
        if settings_moved():  # the request on screen may now name another history file's request
            latest['coverage_download_error'] = 'The settings were reloaded. Refresh history, then download again.'
            sync_coverage_download()
            return
        try:
            latest['coverage_download'] = controller.request_coverage_export(latest['coverage_parent'])
        except (AttributeError, RuntimeError, ValueError):
            latest['coverage_download_error'] = 'Download is unavailable. Refresh history and try again.'
        sync_coverage_download()

    @ui.refreshable
    def draw_coverage():
        # The block is drawn on the runs of a saved target only: not on the list of targets, and not on the rounds of
        # a run, where the box is remembered (``request_history``) but nothing is read or shown.
        latest['coverage_drawn'] = latest['coverage_parent'] is not None and history.kind == 'runs'
        if not latest['coverage_drawn']:
            latest['coverage_download_button'] = None
            return
        with ui.column().classes('w-full gap-2').props('role=region aria-label="Available IPs"'):
            # The box is alone in the first row, ticked or not, so ticking it never moves it from under the pointer.
            with ui.row().classes('cn-monitor-toolbar'):
                box = ui.checkbox('Show Available', value=latest['coverage_on'], on_change=toggle_coverage)
                box._props['data-monitor-coverage'] = 'toggle'
            draw_coverage_body()

    @ui.refreshable
    def draw_coverage_body():
        """Everything under the box. The box redraws only this, never itself: a redraw that replaced it would drop
        the focus of a reader on it and lose a Space pressed on it while the redraw was on its way."""
        latest['coverage_download_button'] = latest['coverage_summary'] = None
        if not latest['coverage_on']:
            return
        latest['coverage_page'] = None
        with ui.column().classes('w-full gap-2'):
            ui.label(COVERAGE_TITLE).props('role=heading aria-level=2').classes('text-subtitle1 text-weight-bold')
            ui.label(COVERAGE_MEANING).classes('cn-muted')
            with ui.row().classes('cn-monitor-toolbar'):
                button = ui.button('Download available IPs', on_click=download_coverage).props('outline dense no-caps')
                button._props['data-monitor-coverage'] = 'download'
                note = ui.label('').classes('cn-muted')
                label = ui.label('').props('role=alert').classes('text-negative')
                latest['coverage_download_button'], latest['coverage_download_label'] = button, label
                latest['coverage_download_note'] = note
                sync_coverage_download()
            # What the download holds and that it leaves the report alone: text on the page, not a tooltip (M9).
            described = ui.label('Downloads every IP of this target line that never replied (Unseen) as CSV, with '
                                 'its note. It is separate from the accumulated report and does not change it. '
                                 'Download table (CSV) below holds this table as filtered.').classes('cn-muted text-sm')
            button._props['aria-describedby'] = described.html_id
            latest['coverage_summary'] = ui.label('Reading the whole history…').props('role=status').classes('text-weight-bold')
            latest['coverage_notices'] = ui.element('div').props('role=status').classes('cn-notice')
            latest['coverage_notices'].set_visibility(False)
            ui.label('Counts describe the whole history; the table shows the selected group and filter.').classes('cn-muted')
            parent = latest['coverage_parent']
            source = monitor_tables.HistorySource(
                controller, 'coverage', parent, generation=latest['config_generation'], on_answer=coverage_answered,
                alive=lambda: alive() and latest['coverage_on'] and latest['coverage_parent'] == parent)
            cn_table(name='monitor-available', label='Available IPs results', columns=monitor_tables.COVERAGE_COLUMNS,
                     source=source, state=latest['coverage_state'], groups=monitor_tables.COVERAGE_GROUPS,
                     empty='No hosts.', menu=monitor_tables.MENU)

    def settings_moved():
        """The controller is past the settings generation this page last saw: what the page shows may belong to
        another history file, so nothing is read for it."""
        known = latest['config_generation']
        return known is not None and controller.snapshot().config_generation != known

    return CoveragePanel(draw_coverage, draw_coverage_body, reset_coverage, sync_coverage_download, release_coverage_download)
