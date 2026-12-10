"""The Monitor form's names choice. Its first complete round uses the same tab choice."""
import asyncio

from . import names_text
from .check_setup import settings_link
from .names_view_picker import ViewPicker, key_for
from .ping import parse_ports
from .target_preview import lines_for_submit


def seeded(tab, setting, configured):
    """Untouched tabs follow Settings; the checkbox is always off without Infoblox."""
    return configured is not False and (tab.on if tab.chosen else setting is True)


class StartNames:
    """The checkbox, picker and saved view lookup for the current Monitor form."""

    def __init__(self, controller, scope, tab, targets, ports, *, sign_in_started):
        from nicegui import ui
        self.controller, self.scope, self.tab = controller, scope, tab
        self.targets, self.ports = targets, ports
        self.state = None
        self._draft = self._task = None
        self._reading = False
        with ui.column().classes("w-full gap-1"):
            self.box = ui.checkbox(names_text.BOX, value=tab.on, on_change=self._toggled)
            self.box._props["data-monitor-names-start"] = "true"
            self.box.disable()
            self.helper = ui.label(names_text.START_HELPER).classes("cn-muted")
            self.box._props["aria-describedby"] = self.helper.html_id
            self.default = ui.link(names_text.SET_DEFAULT, settings_link("webui"))
            self.settings = ui.link(names_text.OPEN_SETTINGS, settings_link("api"))
            self.settings.set_visibility(False)
            self.picker = ViewPicker(controller, scope, tool="monitor", on_change=self._picked,
                                     sign_in_started=sign_in_started)
            self.picker.build()

    @property
    def value(self):
        return bool(self.state is not None and seeded(
            self.tab, getattr(self.state, "monitor_names", None), self.state.infoblox_configured))

    def follow(self, state):
        self.state = state
        configured = state.infoblox_configured
        if not self.tab.chosen and configured is not False:
            self.tab.on = self.value
        if not self.tab.view_chosen and not state.monitor_job_id and not self._reading:
            draft = self._input()
            if draft != self._draft:
                self.tab.view = key_for(None)
            if self.value and draft[1].strip():
                if draft != self._draft:
                    self._draft = draft
                    if self._task is not None and not self._task.done():
                        self._task.cancel()
                    self._task = self.scope.task(self._prepare(draft), name="monitor-start-network-view")
            else:
                self._draft = None
        elif state.monitor_job_id:
            self._draft = None
        self._draw()

    def _draw(self):
        configured = self.state.infoblox_configured if self.state else None
        enabled = self.state is not None and self.state.phase in names_text.USABLE and configured is not False
        self.box.set_enabled(enabled)
        self.box.set_value(self.value)
        self.helper.set_text(names_text.NOT_SET_UP if configured is False else names_text.START_HELPER)
        self.default.set_visibility(configured is not False)
        self.settings.set_visibility(configured is False)
        self.picker.follow(self.state, visible=self.value, value=self.tab.view)

    def _input(self):
        return self.state.config_generation, self.targets.value or "", self.ports.value or ""

    async def _prepare(self, draft):
        _, typed, tcp = draft
        try:
            ports = parse_ports(tcp)
        except ValueError:
            return
        lines = await lines_for_submit(typed, "monitor")
        if not lines or not self.scope.alive or not self.value or self._input() != draft:
            return
        view = await self._read(lines, ports)
        if (self.scope.alive and self.value and not self.tab.view_chosen and not self.state.monitor_job_id
                and self._task is asyncio.current_task() and self._input() == draft):
            self.tab.view = key_for(view)
            self._draw()

    async def _read(self, lines, ports):
        try:
            return await self.controller.saved_monitor_view(lines, ports)
        except (RuntimeError, ValueError):
            return None

    async def resolve(self, lines, ports):
        """Read the latest saved view for the submitted targets, even after a preview."""
        if not self.value or self.tab.view_chosen:
            return
        preview, self._task = self._task, None
        self._draft = None
        if preview is not None and not preview.done():
            preview.cancel()
        generation = self.state.config_generation
        self._reading = True
        try:
            view = await self._read(lines, ports)
        finally:
            self._reading = False
        if self.scope.alive and self.state.config_generation == generation and not self.tab.view_chosen:
            self.tab.view = key_for(view)

    def _toggled(self, event):
        value = bool(event.value)
        if self.scope.alive and self.box.enabled and value != self.value:
            self.tab.on, self.tab.chosen = value, True
            self._draw()

    def _picked(self, key):
        self.tab.view, self.tab.view_chosen = key, True
        self.tab.chosen = True
        self._draw()
