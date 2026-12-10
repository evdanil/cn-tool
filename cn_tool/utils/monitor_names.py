"""The opt-in names job before a command-line Monitor and the columns it adds."""
from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from cn_tool.core.operation import OperationCancelled, OperationControl
from cn_tool.modules import ping_monitor as pm
from cn_tool.utils import api, auth, network_views
from cn_tool.utils.ping_store import AlreadyRunning, StoreError
from cn_tool.webui import lookup_scope, names_describe, names_history, names_lookup, names_text

if TYPE_CHECKING:
    from cn_tool.core.base import ScriptContext


class NamesError(Exception):
    """A refusal before the Monitor starts."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class _CliNames:
    """Names as of the start of this run, for the stored rounds and final results."""

    def __init__(self, cache: names_lookup.NamesCache, view: Optional[str], addresses: dict[str, str],
                 warning: str) -> None:
        self.cache = cache
        self.recording = names_history.RunNames(cache, on=True, view=view)
        self.addresses = addresses
        self.warning = warning

    def on_started(self, run_id: str) -> None:
        pass

    def on_status(self, stage: str, completed: int, total: int) -> None:
        pass

    def on_round(self, run_id: str, revision: int, outcome: pm.RunOutcome) -> None:
        pass

    def round_names_context(self, hosts, rows):
        return self.recording.recording(hosts, rows)

    def add_columns(self, data: dict[str, list[pm.Row]], fmt: str) -> None:
        """Keep the columns stable even when no address has a name."""
        for section in ("seen", "latest", "unseen"):
            for index, row in enumerate(data.get(section, ())):
                host = row["Host"]
                address = (row["Address"] if "Address" in row else
                           self.addresses.get(host) or names_lookup.canonical(host) or "")
                cells = names_text.cells(self.cache.get(names_lookup.canonical(address)))
                labels = {"Host": host, "Address": address,
                          names_text.NAME: _table_cell(cells["name"], fmt),
                          names_text.DESCRIPTION: _table_cell(cells["description"], fmt)}
                data[section][index] = {**labels, **row}


def _table_cell(text: str, fmt: str) -> str:
    return text[:79] + "…" if fmt == "table" and len(text) > 80 else text


def _selected_view(module: pm.PingMonitorModule, ctx: ScriptContext, request: pm.Request,
                   explicit: Optional[str], *, template: Optional[pm.RunInfo],
                   rerun: bool) -> tuple[Optional[str], str]:
    """Read any saved view and check for a running owner before asking Infoblox."""
    store, error = module._open_store(ctx, write=False)
    if error:
        raise StoreError(error)
    saved = None
    if store is not None:
        with store:
            info = store.request(request.key)
            going = module._live(info) if info is not None else None
            if going is not None:
                raise AlreadyRunning(going)
            if explicit is None:
                if template is not None:
                    saved = store.first_run_view(template.id)
                elif not rerun:
                    saved = store.latest_request_view(request.key)
    if explicit is not None:
        return explicit, "--view" if explicit else "--all-views"
    return saved, "saved Monitor run"


class _Stop:
    """Adapt the Monitor's signal handler to the names engine's stop check."""

    def __init__(self, signals) -> None:
        self.signals = signals

    def is_set(self) -> bool:
        return self.signals.stopped


class _OutOfTime(Exception):
    """The shared pre-run lookup deadline expired."""


class _Deadline:
    def __init__(self, control: OperationControl) -> None:
        self.control = control
        self.end = pm.time.monotonic() + names_lookup.BUDGET_SECONDS

    def remaining(self) -> float:
        return max(0.0, self.end - pm.time.monotonic())

    def wait(self, call, *args):
        """Wait for a discovery or DNS call that cannot enforce our own deadline."""
        self.control.checkpoint()
        if not self.remaining():
            raise _OutOfTime
        task = pm._Background(call, *args)
        while (seconds := self.remaining()) > 0:
            done = task.done.wait(min(pm.RESOLVE_POLL, seconds))
            self.control.checkpoint()
            if done and self.remaining():
                return task.result()
        self.control.checkpoint()
        raise _OutOfTime


def _budget_warning(stage: str, view: Optional[str] = None) -> _CliNames:
    warning = f"cn: monitor: Infoblox names lookup reached its time limit while {stage}."
    pm._say(warning)
    return _CliNames(names_lookup.NamesCache(), view, {}, warning)


def prepare(module: pm.PingMonitorModule, ctx: ScriptContext, request: pm.Request,
            explicit: Optional[str], *, template: Optional[pm.RunInfo], rerun: bool) -> _CliNames:
    """Read the requested view once, with the shared names lookup limits."""
    selected, source = _selected_view(module, ctx, request, explicit, template=template, rerun=rerun)
    if not lookup_scope.infoblox_configured(ctx.cfg):
        raise NamesError(3, "--names needs Infoblox: [api] endpoint is not set (cn doctor checks it)")

    on_terminal = pm.ping_live.LiveScreen(pm.get_global_color_scheme(ctx.cfg)).enabled
    progress_step = 0

    def progress(_stage, done, total):
        nonlocal progress_step
        step = (4 * done) // total
        if step > progress_step:
            progress_step = step
            pm._say(f"cn: monitor: Infoblox names: {done:,} of {total:,} addresses checked")

    try:
        username, password = auth.ensure_infoblox_auth(ctx)
        if not username or not password:
            raise NamesError(3, "--names needs an Infoblox login")
        with pm.ping_live.StopSignals() as stop:
            control = OperationControl(_Stop(stop), lambda _: None, progress if on_terminal else None)
            deadline = _Deadline(control)

            def discover(ctx, uri, **kwargs):
                control.checkpoint()
                response = api.request_result(ctx, uri, **kwargs)
                control.checkpoint()
                if response.status_code == 401:
                    raise NamesError(3, api.describe_infoblox_failure(response).rstrip("."))
                return response

            def resolve_scope():
                scope = network_views.names_scope(ctx, selected, discover, source=source)
                return scope, scope.grid()

            try:
                scope, grid = deadline.wait(resolve_scope)
            except _OutOfTime:
                wanted = network_views.configured_view(ctx) if selected is None else selected
                if wanted:
                    raise NamesError(3, f"cannot check network view '{wanted}' within the names lookup time limit")
                return _budget_warning("listing network views")
            problem = scope.problem()
            if problem:
                raise NamesError(problem.exit_code, problem.message)
            view = scope.names_view if not grid.error or scope.requested else None
            if on_terminal:
                if explicit is None:
                    line = scope.banner() or f"Infoblox names in {_view_text(view)}."
                    pm._say(f"cn: monitor: {line}")
                pm._say("cn: monitor: Looking up Infoblox names…")

            addresses = {}
            size = pm.bulk_ping.BATCH_SIZE
            try:
                for start in range(0, len(request.hosts), size):
                    targets, _ = deadline.wait(module._address_targets, request.hosts[start:start + size])
                    addresses.update(targets)
            except _OutOfTime:
                return _budget_warning("resolving target addresses", view)
            distinct = {names_lookup.canonical(address) for address in addresses.values()} - {None}
            cache = names_lookup.NamesCache()
            planned = names_lookup.plan(
                {"names_for": "ping", "inputs": list(addresses.values()),
                 "networks": names_lookup.networks_of(request.tokens)},
                cache,
            )
            reader = names_describe.Reader()
            result = names_lookup.lookup(ctx, scope, planned, control, cache, describe=reader,
                                         clock=pm.time.monotonic, budget=deadline.remaining())
            control.checkpoint()
            if result["ended"] == "stopped":
                raise OperationCancelled
            if result["ended"] == "refused" and not result["entries"]:
                raise NamesError(3, "Infoblox refused the login")
    except (OperationCancelled, KeyboardInterrupt):
        raise NamesError(130, "Infoblox names lookup interrupted") from None

    warning = _warning(result, view, len(distinct), len(planned.scope), reader, grid.error)
    if warning:
        pm._say(warning)
    return _CliNames(cache, view, addresses, warning)


def _warning(result, view: Optional[str], total: int, covered: int, reader: names_describe.Reader,
             grid_error: str) -> str:
    outcome = names_lookup.classify(result)
    notes = []
    if grid_error:
        notes.append(f"Could not list network views. {grid_error}")
    if outcome["kind"] in ("partial", "lookup_error"):
        notes.append(outcome["message"])
    remaining = result["remaining"] + total - covered
    if remaining:
        notes.append(f"{remaining:,} addresses left to look up.")
    if reader.unreadable:
        notes.append("Some descriptions could not be read.")
    if not notes:
        return ""
    detail = " ".join(notes)
    return (f"cn: monitor: Infoblox names in {_view_text(view)}: {detail} "
            f"(names for {outcome['matched_count']:,} of {total:,} addresses)")


def _view_text(view: Optional[str]) -> str:
    if view is None:
        return "Infoblox's default view"
    return f"network view {view}" if view else "all network views"
