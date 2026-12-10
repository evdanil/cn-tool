"""A tab's deletion selection, scoped to the History list it is working on."""
import json

from cn_tool.utils.ping_store import MAX_HISTORY_DELETE


class HistorySelection:
    def __init__(self, alive):
        self.alive = alive
        self.key = None
        self.active = False
        self.rows = {}
        self._boxes = []
        self._button = self.remove = None

    def bind(self, key):
        if key != self.key:
            self.clear()
            self.key = key

    def clear(self):
        self.active = False
        self.rows.clear()

    def toggle(self):
        if self.active:
            self.clear()
        else:
            self.active = True

    def toolbar(self, kind, *, toggle, remove, busy, reason=''):
        from nicegui import ui

        self._boxes = []
        self._busy = busy
        with ui.row().classes('cn-monitor-toolbar'):
            button = ui.button('Done selecting' if self.active else f'Select {kind}', on_click=toggle)
            button.props('outline dense no-caps data-monitor-select-history')
            button.set_enabled(not busy and (self.active or not reason))
            self._button, self._reason = button, reason
            if reason:
                reason_label = ui.label(reason).classes('cn-muted')
                button._props['aria-describedby'] = reason_label.html_id
            if self.active:
                self.status = ui.label().props('role=status').classes('cn-muted')
                self.remove = ui.button(f'Delete selected {kind}', on_click=remove)
                self.remove.props('outline dense no-caps color=negative')
                self._update()

    def pending(self, busy):
        self._busy = busy
        if self._button is not None and not self._button.is_deleted:
            self._button.set_enabled(not busy and (self.active or not self._reason))
        if self.active and self.remove is not None and not self.remove.is_deleted:
            self._update()

    def checkbox(self, item, label, *, allowed=True):
        from nicegui import ui

        identity = item['id']
        key = self.key

        def change(event):
            if not self.alive() or box.is_deleted or key != self.key or not self.active or not box.enabled:
                return
            if event.value:
                self.rows[identity] = item
            else:
                self.rows.pop(identity, None)
            self._update()

        box = ui.checkbox(value=identity in self.rows, on_change=change).props('aria-label=' + json.dumps(label))
        self._boxes.append((box, identity, allowed))
        self._enable_box(box, identity, allowed)

    def _enable_box(self, box, identity, allowed):
        box.set_enabled(allowed and not self._busy and (len(self.rows) < MAX_HISTORY_DELETE or identity in self.rows))

    def _update(self):
        count = len(self.rows)
        self.status.set_text(f'{count} selected' if count < MAX_HISTORY_DELETE else f'{count} selected (batch limit)')
        self.remove.set_enabled(count > 0 and not self._busy)
        for box, identity, allowed in self._boxes:
            self._enable_box(box, identity, allowed)
