"""The network-view choice shared by Ping, the Monitor and its saved rounds."""
from . import names_text, names_views

CSS = """
.cn-names-view-picker { display:flex; flex-wrap:wrap; align-items:center; gap:4px 8px; max-width:100%; min-width:0; }
.cn-names-view-picker .q-select { width:14rem; max-width:100%; min-width:0; }
.cn-names-view-picker .q-field__control { min-height:40px; }
.cn-names-view-picker button { min-height:40px; }
.cn-names-view-picker .cn-muted { overflow-wrap:anywhere; }
"""


def key_for(view):
    """The picker key for a resolved view, with None for the default."""
    if view is None:
        return "default"
    return f"view:{view}" if view else "all"


class ViewPicker:
    """A shared select and a List views button. Programmatic updates never request a lookup."""

    def __init__(self, controller, scope, *, tool, on_change, sign_in_started, allowed=lambda: True):
        self.controller, self.scope, self.tool = controller, scope, tool
        self.on_change, self.sign_in_started, self.allowed = on_change, sign_in_started, allowed
        self.job = self.error = None
        self.group = self.select = self.single = self.list = self.note = None
        self.value = None
        self._quiet = False

    def build(self):
        from nicegui import ui
        self.scope.head_once("names-view-picker", css=CSS)
        with ui.element("div").classes("cn-names-view-picker") as self.group:
            self.select = ui.select({}, label=names_text.VIEW_LABEL, on_change=self._changed).props("outlined dense")
            self.select._props.update({"aria-label": names_text.VIEW_LABEL, "data-names-view": "select"})
            self.single = ui.label("").classes("cn-muted")
            self.single._props["data-names-view"] = "single"
            self.list = ui.button(names_text.LIST_VIEWS, on_click=self._list_views).props("outline dense no-caps")
            self.note = ui.label("").classes("cn-muted")
        self.group.set_visibility(False)
        return self.group

    def follow(self, state, *, visible, value, stored=None):
        if self.group is None or self.group.is_deleted:
            return
        self.group.set_visibility(visible)
        if not visible:
            return
        listed = getattr(state, "network_views", None)
        choices = dict(names_views.options(state, stored=stored))
        busy = names_text.busy(state)
        if value is not None and value.startswith("view:") and value not in choices:
            # Keep an explicit or stored view when the grid list is missing or changes.
            name = names_views.payload_view(value)
            if not listed or tuple(listed) != (name,):
                choices[value] = name
                if not any(key in choices for key in ("default", "all")):
                    choices["default"] = f"Default: {listed[0]}"
                    choices["all"] = names_text.ALL_VIEWS
        self.value = value
        self._quiet = True
        try:
            target = value if value in choices else None
            if choices != self.select.options or target != self.select.value:
                self.select.set_options(choices, value=target)
                filtered = len(choices) > 10
                for prop in ("hide-selected", "fill-input"):
                    self.select._props.set_bool(prop, filtered)
                self.select._props["input-debounce"] = 0
                self.select._props["placeholder"] = names_text.CHOOSE_VIEW if value is None else ""
                self.select.update()
        finally:
            self._quiet = False
        self.select.set_visibility(bool(choices))
        # A disabled QSelect without an input drops the element its label names.
        self.select._props.set_bool("use-input", busy or len(choices) > 10)
        self.select.set_enabled(not busy)
        self.single.set_visibility(not choices and bool(listed))
        self.single.set_text(f"{names_text.VIEW_LABEL}: {listed[0]}" if listed else "")
        self.list.set_visibility(listed is None)
        self.list.set_enabled(not busy)
        outcome = getattr(state, "views_outcome", None) or {}
        listing = self.job is not None and state.active_job_id == self.job
        finished = self.job is not None and not listing and (listed is not None or outcome)
        if finished:
            self.job = None
            self.error = (outcome.get("message") or names_text.VIEWS_UNAVAILABLE) if listed is None else None
        self.note.set_text(names_text.LISTING_VIEWS if listing else (self.error or "") if listed is None else "")
        self.note.set_visibility(bool(self.note.text))

    def _changed(self, event):
        if not self.scope.alive or self._quiet or event.value is None or event.value == self.value:
            return None
        self.value = event.value
        return self.on_change(event.value)

    def _list_views(self):
        if not self.scope.alive or not self.allowed() or not self.list.enabled:
            return
        try:
            job = self.controller.request_views(self.tool)
        except RuntimeError as error:
            self.error = str(error)
            return
        self.job, self.error = job, None
        self.sign_in_started(job)
