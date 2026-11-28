"""
The Subnets summary's combined export (issue 227, design note ``docs/plans/webui-r4-02-row-actions.md`` section 6): one
table with the detail rows of every network of a result (Download all, Copy all) or of the networks ticked in the
summary (Download selected, Copy selected).

The columns are ``Subnet``, ``Network view`` (only when some network has one), ``Section`` (the detail section a row
came from), then the sections' own columns, first seen first. The rows are counted before anything is built, so a result
that is too large is refused at once and the page stays responsive; the file or the text is built on a thread. Download
takes at most ``MAX_DOWNLOAD_ROWS`` rows and Copy ``table_actions.MAX_COPY_ROWS``.

The top of the module is pure; NiceGUI is imported inside ``CombinedExport``.
"""
from __future__ import annotations

import asyncio
from datetime import datetime

from . import table_actions, table_export
from .tables import cell_text, column_label

MAX_DOWNLOAD_ROWS = 250_000
MAX_COPY_ROWS = table_actions.MAX_COPY_ROWS
LEAD = ('Subnet', 'Network view', 'Section')
BOUNDS = (f'Download takes up to {MAX_DOWNLOAD_ROWS:,} detail rows and Copy up to {MAX_COPY_ROWS:,}. '
          'Unused addresses are not included: use Download available IPs.')
CSS = """
.cn-combined-export { display:flex; flex-flow:row wrap; align-items:flex-start; gap:4px 16px; width:100%; min-width:0; }
.cn-combined-controls { display:flex; flex-direction:column; gap:4px; min-width:0; max-width:100%; }
.cn-combined-help { flex:1 1 24rem; min-width:0; }  /* beside the buttons on a desktop, under them where it would be narrower than this */
.cn-combined-export > [data-combined-status] { flex:0 0 100%; }
.cn-combined-export > [data-combined-status]:empty { display:none; }
"""
SELECT_FIRST = 'Select at least one network in the table first.'
NO_ROWS = 'These networks have no detail rows.'


def row_count(groups) -> int:
    """The detail rows of ``groups``, counted without building them."""
    return sum(len(rows) for group in groups for rows in (group.get('tables') or {}).values())


def refusal(count, copy) -> str:
    """'' when ``count`` rows may be exported, else why not and what to do."""
    limit = MAX_COPY_ROWS if copy else MAX_DOWNLOAD_ROWS
    if count <= limit:
        return ''
    action = 'Copy' if copy else 'Download'
    advice = ' Download takes more.' if copy and count <= MAX_DOWNLOAD_ROWS else ''
    return (f'These networks have {count:,} detail rows. {action} takes up to {limit:,}: select fewer networks.{advice}').strip()


def selection_text(count, total) -> str:
    """The selection in words: also what the page's polite region says."""
    if not count:
        return 'No networks selected.'
    return f"{count:,} of {total:,} {'network' if total == 1 else 'networks'} selected."


def combined(groups):
    """``(headings, records)``: the detail rows of ``groups`` in one table, networks in the order given. A column of the
    sections that has a lead column's heading is told apart by "(detail)"."""
    with_view = any(group.get('network_view') for group in groups)
    lead = [heading for heading in LEAD if heading != 'Network view' or with_view]
    keys = table_export.table_columns(row for group in groups for rows in (group.get('tables') or {}).values() for row in rows)
    headings = {key: column_label(key) + (' (detail)' if column_label(key) in lead else '') for key in keys}
    records = []
    for group in groups:
        for section, rows in (group.get('tables') or {}).items():
            for row in rows:
                record = {'Subnet': str(group.get('network') or ''), 'Section': str(section)}
                if with_view:
                    record['Network view'] = str(group.get('network_view') or '')
                for key, value in row.items():
                    if key in headings:
                        record[headings[key]] = cell_text(value)
                records.append(record)
    return lead + list(dict.fromkeys(headings.values())), records


def filename(selected) -> str:
    return table_export.export_filename('subnets-selected' if selected else 'subnets-all', datetime.now())


class CombinedExport:
    """The four buttons above the summary and their lines. ``groups()`` are the result's detail groups now;
    ``chosen()`` the ids of the ticked networks."""

    def __init__(self, groups, chosen, *, client):
        from nicegui import ui

        self.groups, self.chosen, self.client = groups, chosen, client
        self.buttons = {}
        self.busy = False
        from .scope import add_once
        add_once(client, 'combined-export', css=CSS)
        with ui.element('div').props('role=group aria-label="Details of several networks"').classes('cn-combined-export'):
            # The buttons with the selection under them, and the help beside both where there is room (CSS): the group
            # is two lines high there, so the first network of a result stays on the first screen (results first).
            with ui.element('div').classes('cn-combined-controls'):
                with ui.element('div').classes('row items-center gap-2'):
                    for key, label, selected, copy in (('download-all', 'Download all', False, False), ('copy-all', 'Copy all', False, True),
                                                       ('download-selected', 'Download selected', True, False),
                                                       ('copy-selected', 'Copy selected', True, True)):
                        button = ui.button(label, on_click=lambda _, s=selected, c=copy: self.run(s, c)).props('outline dense no-caps')
                        button._props['data-combined-export'] = key
                        self.buttons[key] = button
                self.selection = ui.label('').classes('cn-muted').props('data-combined-selection')
            ui.label('One table with the detail rows of every network, a Subnet column and the network view. ' + BOUNDS
                     ).classes('cn-muted text-sm cn-combined-help')
            # An export's status line, like the tables' (the page's one polite voice is the outcome's: ``OTHER_VOICES``).
            self.status = ui.label('').props('role=status aria-live=polite data-combined-status').classes('cn-muted cn-table-export-status')
        self.show(len(chosen()), len(groups()))

    def show(self, count, total):
        """The selection line, and the selected buttons off (``aria-disabled``, never ``disabled``) with nothing ticked."""
        self.selection.set_text(selection_text(count, total))
        for key in ('download-selected', 'copy-selected'):
            off = 'false' if count else 'true'
            if self.buttons[key]._props.get('aria-disabled') != off:
                self.buttons[key]._props['aria-disabled'] = off
                self.buttons[key].update()

    def _set_busy(self, busy):
        self.busy = busy
        for button in self.buttons.values():
            if busy:
                button._props['aria-busy'] = 'true'
            else:
                button._props.pop('aria-busy', None)
            button.update()

    async def run(self, selected, copy):
        if self.busy or self.status.is_deleted:
            return
        groups = list(self.groups())
        if selected:
            ids = set(self.chosen())
            groups = [group for group in groups if group['id'] in ids]
            if not groups:
                self.status.set_text(SELECT_FIRST)
                return
        count = row_count(groups)
        problem = refusal(count, copy) or ('' if count else NO_ROWS)
        if problem:
            self.status.set_text(problem)
            return
        self._set_busy(True)
        self.status.set_text(f'Preparing {count:,} rows…')
        try:
            headings, records = await asyncio.to_thread(combined, groups)
            build = table_export.tsv_text if copy else table_export.csv_bytes
            text = await asyncio.to_thread(build, headings, records)
            if self.status.is_deleted or self.client.is_deleted:
                return
            noun = f"{len(groups):,} {'network' if len(groups) == 1 else 'networks'}"
            if copy:
                _, message = await table_actions.write_clipboard(
                    self.client, text, len(records), done=f'Copied {len(records):,} rows from {noun}. Paste them into Excel.')
            else:
                with self.client:
                    table_actions.offer_csv(text, filename(selected))
                message = f'Downloaded {len(records):,} rows from {noun}.'
            self.status.set_text(message)
        except Exception:
            if not self.status.is_deleted:
                self.status.set_text(table_actions.EXPORT_FAILED)
        finally:
            if not self.status.is_deleted:
                self._set_busy(False)
