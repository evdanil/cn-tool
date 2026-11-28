"""
The row selection and the row menu of a ``cn_table`` (R4-02, R4-05), as the part of ``TableHandle`` they are: the ticks of
``RowSelect``, the heading's select-all checkbox, a choice in the page's menu (``row_actions``: Copy, Copy column, a tool to
prefill) and the table's status line. ``TableHandle`` inherits ``TableSelectMixin``; ``tables`` is imported inside the
methods (it imports this module).
"""
from __future__ import annotations

import json

from . import row_actions


class TableSelectMixin:
    # --- selection -----------------------------------------------------------------------------------------------

    def _ids(self, rows) -> list:
        from .tables import is_blank
        key = self.select.id_key
        return [str(row.get(key)) for row in rows if not is_blank(row.get(key))]

    def _selectable(self) -> bool:
        from .tables import RowsSource
        return self.select is not None and isinstance(self.source, RowsSource)

    def selected_ids(self) -> list:
        """The ids of the ticked rows, in the order of the source's rows (whatever the filter shows now)."""
        if not self._selectable():
            return []
        return [identity for identity in self._ids(self.source.rows) if identity in self.state.selected]

    def selected_rows(self) -> list:
        """The ticked rows, in the order of the source's rows."""
        from .tables import is_blank
        if not self._selectable():
            return []
        key = self.select.id_key
        return [row for row in self.source.rows if not is_blank(row.get(key)) and str(row.get(key)) in self.state.selected]

    async def set_selection(self, identities=()):
        """Tick exactly these rows (ids that no row has are ignored) and draw."""
        if not self._selectable():
            return
        self.state.selected = set(map(str, identities)) & set(self._ids(self.source.rows))
        self._draw_selection(rows=True)

    def _draw_selection(self, rows=False, notify=True):
        """Show what is ticked: the rows' checkboxes (``rows``), the heading's (always pushed to the browser: a click
        changed the box there without the server's copy of it), and tell the page (``notify``)."""
        if self.page is None:
            return
        if rows:
            self._body.set_content(self._body_markup(self.page))
        if self._select_all is not None:
            matching = self._ids(self.source.filtered(self.state))
            ticked = sum(1 for identity in matching if identity in self.state.selected)
            label = (f'Select all {len(matching):,} {self.select.noun} as filtered' if matching
                     else f'No {self.select.noun} to select')
            if self._select_all._props.get('aria-label') != label:
                self._select_all._props['aria-label'] = label
                self._select_all.update()
            if self._client is not None and not self._client.is_deleted:
                self._client.run_javascript(
                    f'(() => {{ const box = document.getElementById({json.dumps(self._select_all.html_id)}); if (!box) return; '
                    f'box.checked = {json.dumps(bool(matching) and ticked == len(matching))}; '
                    f'box.indeterminate = {json.dumps(0 < ticked < len(matching))}; '
                    f'box.disabled = {json.dumps(not matching)}; }})()')
        if notify and self.select.on_change is not None:
            self.select.on_change(self)

    async def _select_changed(self, event):
        args = event.args if isinstance(event.args, dict) else {}
        if not self._selectable():
            return
        state = self.state
        if isinstance(args.get('all'), bool):
            matching = set(self._ids(self.source.filtered(state)))
            state.selected = state.selected | matching if args['all'] else state.selected - matching
            self._draw_selection(rows=True)
        elif isinstance(args.get('id'), str) and isinstance(args.get('checked'), bool):
            if args['id'] not in set(self._ids(self.source.rows)):
                return
            (state.selected.add if args['checked'] else state.selected.discard)(args['id'])
            self._draw_selection()

    # --- the row menu and Copy -----------------------------------------------------------------------------------

    def _say(self, text):
        """The table's status line: the export's, else its own (a table without an export draws one for the menu)."""
        line = self.export_controls['status'] if self.export_controls is not None else self._status
        if line is not None and not line.is_deleted:
            line.set_text(text)

    def _button_selector(self, row, key):
        """Where the focus goes back to when the question after a choice is cancelled: the cell's button."""
        if isinstance(row, int) and isinstance(key, str) and key:
            return (f'[data-cn-table="{self.name}"] tr[data-row="{row}"] td[data-col={json.dumps(key)}] [data-row-menu], '
                    f'[data-cn-table="{self.name}"] .cn-table-scroll')
        return f'[data-cn-table="{self.name}"] .cn-table-scroll'

    async def _menu_picked(self, event):
        """A choice in the page's one menu (``row_actions``): Copy, Copy column, or a tool to prefill (D5)."""
        from . import table_actions
        from .tables import cell_text
        args = event.args if isinstance(event.args, dict) else {}
        action, key, index = args.get('action'), args.get('col'), args.get('row')
        value = row_actions.clean_value(args.get('value'), cut=bool(args.get('cut')))
        if self.menu is None or not self._alive():
            return
        if action in row_actions.COLUMN_ACTIONS:
            await self._copy_column(key, action == row_actions.COPY_COLUMN)
            return
        if value is None:
            return
        if args.get('cut'):  # a value longer than the page sends back whole: the server reads it from the row
            full = cell_text((self.row(int(index)) or {}).get(key) if isinstance(index, (int, str)) and str(index).isdigit() else None).strip()
            if not full.startswith(value):
                self._say(row_actions.CHANGED)  # the row is not the one the menu was opened on
                return
            value = full
        if action == row_actions.COPY:
            _, message = await table_actions.write_clipboard(self._client, value, 1, done=row_actions.copied_value(value))
            self._say(message)
        elif len(value) <= row_actions.MAX_VALUE and action in row_actions.actions_for(value, self.menu.own):
            from .lookup_inputs import SOURCES
            await row_actions.hand_over_value(
                self._client, action, value, self.menu.source or SOURCES.get(self.name, 'this table'),
                fallback=self._button_selector(int(index) if str(index).isdigit() else None, key), alive=self._alive,
                say=self._say)

    async def _copy_column(self, key, lines):
        """Copy column: the non-blank values of ``key`` in every row as filtered, one per line or comma separated."""
        from dataclasses import replace

        from . import table_actions
        from .tables import CHROME, TableUnavailable, cell_text

        column = next((column for column in self.columns if column.key == key and column.kind not in CHROME), None)
        controls = self.export_controls
        if column is None or (controls is not None and table_actions.is_busy(controls)):
            return
        if controls is not None:
            table_actions.set_busy(controls, True)
        try:
            known = self.page.total if self.page is not None else None
            refusal = row_actions.column_refusal(known) if known is not None else ''
            if not refusal:
                try:
                    rows = await self.source.all_rows(replace(self.state))
                except TableUnavailable as problem:
                    self._say(str(problem))
                    return
                refusal = row_actions.column_refusal(len(rows))
            if refusal:
                self._say(refusal)
                return
            values = [text for text in (cell_text(row.get(key)).strip() for row in rows) if text]
            if not values:
                self._say(row_actions.nothing_to_copy(column.heading))
                return
            if self._client is None or self._client.is_deleted:
                return
            _, message = await table_actions.write_clipboard(
                self._client, row_actions.column_text(values, lines), len(values),
                done=row_actions.copied_column(len(values), column.heading))
            self._say(message)
        finally:
            if controls is not None:
                table_actions.set_busy(controls, False)
