# modules/ping_monitor_menu.py
"""
The Ping Monitor's menu item m (``_Menu``): the list of recorded requests, the summary of one, deleting and
clearing, a rerun, and a new run with its questions.

A part of ``cn_tool/modules/ping_monitor.py``, the home: the one namespace that the tests, the web UI and the loader
know. This file holds code moved out of it, and reads every module-level name of the home through the home module
when it runs: ``pm.time.monotonic()``, ``pm.console``, ``pm._clock(…)``, a name defined in this file included. A name
a test replaces on ``ping_monitor`` is then the one this code sees. So this file imports nothing but ``typing`` names
and, in its last line, the home; it uses ``pm.`` inside functions only (either file can be imported first); and the
home imports every definition back, so ``ping_monitor._NAME`` is the object defined here. The rules are held by
``tests/test_modules_ping_monitor_layout.py`` (docs/plans/release-speed.md, section 10.2).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, List, Optional, Tuple

if TYPE_CHECKING:
    from cn_tool.core.base import ScriptContext
    from cn_tool.modules.ping_monitor import PingMonitorModule, Request, Rerun, RunOutcome
    from cn_tool.utils.ping_store import Deletion, PingStore, RequestInfo, RunInfo


# --- the menu ----------------------------------------------------------------------------------------------

_CLEARED: Any = object()  # what the list's pick returns once ``c`` has emptied the history


class _Menu:
    """Menu item m (plan sections 2.1 and 2.3): the list of recorded requests, the summary of one picked from it
    (a window, ``g``, ``f``, ``n``, ``r``, ``d``), ``c`` at the list, and a new run with its questions and its summary."""

    def __init__(self, module: PingMonitorModule, ctx: ScriptContext) -> None:
        self.module = module
        self.ctx = ctx
        self.colors = pm.get_global_color_scheme(ctx.cfg)
        self.deleted = False  # something was deleted: an empty history then ends the item instead of asking for targets

    # -- printing and asking ---------------------------------------------------------------------------
    def _say(self, text: str, color: str = "description") -> None:
        pm.console.print(f"[{self.colors[color]}]{pm.escape(text)}[/]")

    def _ask(self, prompt: str) -> str:
        return pm.read_user_input(self.ctx, prompt).strip()

    def _yes(self, prompt: str) -> bool:
        while True:
            answer = self._ask(prompt).lower()
            if answer in ("", "y", "yes"):
                return True
            if answer in ("n", "no"):
                return False
            self._say("Answer y or n.", "error")

    def _store(self) -> Optional[PingStore]:
        """The history for reading, or None (nothing recorded, or an error, which is printed)."""
        store, error = self.module._open_store(self.ctx, write=False)
        if error:
            self._say(f"Ping history: {error}", "error")
        return store

    # -- the list --------------------------------------------------------------------------------------
    def go(self) -> None:
        while True:
            store = self._store()
            infos: List[RequestInfo] = []
            if store is not None:
                with store:
                    try:
                        infos = store.requests()
                    except pm.StoreError as error:
                        self._say(f"Ping history: {error}", "error")
            if self.deleted and not infos:
                self._say("The ping history is empty.")
                return
            picked = self._pick(infos) if infos else None
            if picked is pm._CLEARED:
                continue  # read again: nothing is left (or a run that started since is listed)
            if picked is None:
                self.new_run(None)
                return
            if not self.summary(picked):
                return

    def _pick(self, infos: List[RequestInfo]) -> Optional[RequestInfo]:
        """The list, newest first, and the request whose number is typed; None for Enter (a new run), ``_CLEARED`` once
        ``c`` has deleted everything."""
        rows = [self.module._request_row(info, "table", number) for number, info in enumerate(infos[:pm.LIST_SHOWN], 1)]
        pm.print_table_data(self.ctx, {"Recorded pings, newest first": rows})
        if len(infos) > pm.LIST_SHOWN:
            self._say(f"(+{len(infos) - pm.LIST_SHOWN} older; cn monitor --list shows all)")
        while True:
            answer = self._ask("Number to see its summary, c to clear the history, or Enter for a new run: ")
            if not answer:
                return None
            if answer.lower() == "c":
                if self._clear(infos):
                    return pm._CLEARED
                continue
            if answer.isdecimal() and 1 <= int(answer) <= len(rows):  # isdigit() takes "²", which int() refuses
                return infos[int(answer) - 1]
            self._say("Invalid choice", "error")

    # -- a recorded request ----------------------------------------------------------------------------
    def summary(self, picked: RequestInfo) -> bool:
        """A recorded request's summary, from the store alone, until Enter (True: back to the list) or ``n`` (False:
        the new run has ended the item)."""
        since: Optional[float] = None
        while True:
            store = self._store()
            if store is None:
                return True
            with store:
                try:
                    info = store.request(picked.key)
                    if info is None:
                        self._say("This request is no longer in the ping history.", "error")
                        return True
                    outcome = self.module._read(store, info, since=since)
                    runs = store.runs(info.id)
                except pm.StoreError as error:
                    self._say(f"Ping history: {error}", "error")
                    return True
            self._show(info, runs, outcome)
            while True:
                answer = self._ask(
                    "Window, g, f, n or Enter: " if outcome.running else "Window, g, n, r, d or Enter: ")
                if not answer:
                    return True
                if answer.lower() == "n":
                    if self.new_run(info):
                        return False
                    continue
                if answer.lower() == "r":
                    started = self._again(info)
                    if started is None:  # the request is gone or the history unreadable (said): back to the list
                        return True
                    if started:
                        return False
                    continue
                if answer.lower() == "d":
                    if self._delete(info):
                        return True
                    continue
                if answer.lower() == "g":
                    self._grid(outcome)
                    break
                if answer.lower() == "f":
                    if not outcome.running:
                        self._say("No run of these targets is going on: f follows one.", "error")
                        continue
                    self._follow(info, outcome, since)
                    break
                try:
                    since = pm._since(pm.ph.parse_window(answer))
                except ValueError as error:
                    self._say(str(error), "error")
                    continue
                break

    def _show(self, info: RequestInfo, runs: List[RunInfo], outcome: RunOutcome) -> None:
        tracker = outcome.tracker
        pm.console.print()
        self._say(pm._title(info), "header")
        self._say(self._runs_line(runs))
        if tracker.rounds:
            pm.print_table_data(self.ctx, {pm.SHEET: self.module._display_rows(outcome)})
            answering = sum(1 for char in tracker.cells() if char in pm.ph.SEEN)
            self._say(
                f"{pm._rounds(outcome.rounds)} from {pm._when(tracker.first_round)} to {pm._when(tracker.last_round)} · "
                f"{len(tracker.summaries())} of {len(outcome.request.hosts)} hosts seen · "
                f"{answering} answering in the last round"
            )
        else:
            self._say("No round recorded in this window.")
        keys = ["Enter: back", "24h or 2026-10-08: narrow it", "g: grid"]
        keys += ["f: follow live"] if outcome.running else []
        keys += ["n: a new run of these targets"]
        if not outcome.running:  # f follows a run; r and d need none going on
            keys += [f"r: run it again ({pm._rerun(pm.ph.short_id(info.key), runs)[0].text()})",
                     "d: delete it from the history"]
        self._say(" · ".join(keys))

    def _runs_line(self, runs: List[RunInfo]) -> str:
        """``Runs: running since 09:00:00 (14 rounds, every 1m, until 11:00:00); finished 2026-10-08 22:00–06:00
        (480 rounds, every 1m); 288 one-round runs, the last at 09:10:03``."""
        now = pm.time.time()
        periodic = [run for run in runs if run.interval is not None]
        once = [run for run in runs if run.interval is None]
        parts = [self._run_text(run, now) for run in periodic[:pm.RUNS_SHOWN]]
        if len(periodic) > pm.RUNS_SHOWN:
            parts.append(f"{len(periodic) - pm.RUNS_SHOWN} more")
        if once:
            parts.append(f"{len(once)} one-round run{'s' if len(once) > 1 else ''}, the last at {pm._clock(once[0].started, now)}")
        return "Runs: " + ("; ".join(parts) if parts else "none")

    def _run_text(self, run: RunInfo, now: float) -> str:
        state, _ = self.module._state(run, now)
        details = [pm._rounds(run.rounds), f"every {pm._span(run.interval or 0)}"]
        if state == "running":
            if run.until is not None:
                details.append(f"until {pm._clock(run.until, now)}")
            return f"running since {pm._clock(run.started, now)} ({', '.join(details)})"
        end = run.ended if run.ended is not None else run.heartbeat
        return f"{pm.state_text(state, '')} {pm._period(run.started, end)} ({', '.join(details)})"

    def _grid(self, outcome: RunOutcome) -> None:
        """``g``: the grid of the last stored round, a still picture, with ``x`` for the hosts gone silent."""
        tracker = outcome.tracker
        if not tracker.rounds:
            self._say("No round recorded in this window.")
        else:
            request = outcome.request
            header = f"{pm.SHEET} · {request.short_id} · round {tracker.rounds} · {pm._when(tracker.last_round)}"
            lines = pm.frame(request, request.blocks(), tracker, {}, width=pm.console.width, height=pm.console.height,
                          view="grid", header=header, footer="")
            pm.console.print(pm.ping_live.to_text(lines[:-1], self.colors))
        pm.press_any_key(self.ctx)

    def _follow(self, info: RequestInfo, outcome: RunOutcome, since: Optional[float]) -> None:
        """``f``: the live view of the run going on, until it ends or ``q``; the summary is then read again."""
        if not pm.ping_live.LiveScreen(self.colors).enabled:
            self._say("Following needs a terminal on stderr.", "error")
            return
        store = self._store()
        if store is None:
            return
        with store:
            try:
                pm._Follow(self.module, self.ctx, store, info, outcome, since).go()
            except pm.StoreError as error:
                self._say(f"Ping history: {error}", "error")

    # -- deleting from the history ---------------------------------------------------------------------
    def _delete(self, info: RequestInfo) -> bool:
        """``d``: the request deleted from the history after a question. True when it is gone (back to the list), False
        when it stays (the summary asks again)."""
        going = self.module._deletion_going([info])
        if going:
            run = going[0]
            if self.module._going_on(run):
                self._say(f"A run of these targets is going on ({pm._started_on(run, pm.time.time())}): stop it or let it end, "
                          "then delete it.", "error")
            else:
                self._say(pm._capital(self.module._deletion_text([info], going)), "error")
            return False
        deletion = self._remove([info], whole=False)
        if deletion is None:
            return False
        if not deletion.requests:  # another cn deleted it meanwhile
            self._say("This request is no longer in the ping history.", "error")
            return True
        gone = deletion.requests[0]
        self._say(f"Deleted {pm.ph.short_id(gone.key)} from the ping history: {pm._count(gone.runs, 'run')}, "
                  f"{pm._rounds(gone.rounds)}.")
        return True

    def _clear(self, infos: List[RequestInfo]) -> bool:
        """``c``: the whole history deleted after a question. True when it is (the list is read again), False when it
        stays (the list asks again)."""
        going = self.module._deletion_going(infos)
        if going:
            self._say(pm._capital(self.module._deletion_text(infos, going)), "error")
            return False
        return self._remove(infos, whole=True) is not None

    def _remove(self, infos: List[RequestInfo], *, whole: bool) -> Optional[Deletion]:
        """The question for ``infos`` (one request, or the whole history), then the delete. None when nothing was deleted
        and the request stays (declined, refused, failed: each said); else the deletion, which may hold no request
        when another cn was first. The error colour marks what went wrong, never a "no"."""
        lines, question = pm._asking(self.module._history_path(self.ctx), infos, whole=whole)
        for line in lines:
            self._say(line)
        if not pm._confirmed(self.ctx, question):
            self._say("Nothing was deleted.")
            return None
        store, error = self.module._open_store(self.ctx, write=True, create=False)
        if error:
            self._say(f"Ping history: {error}", "error")
            return None
        if store is None:  # the file is gone
            self.deleted = True
            return pm.Deletion(())
        with store:
            try:
                deletion, warning = self.module._delete(store, None if whole else [infos[0].key], whole=whole)
            except pm.StoreError as exc:
                self._say(f"Ping history: {exc}", "error")
                return None
        if deletion.going_on:  # a run started while the question waited
            self._say(pm._capital(self.module._deletion_text(deletion.requests, deletion.going_on)), "error")
            return None
        self.deleted = True
        if warning:
            self._say(f"Ping history: {warning}; {pm._KEEPS_SPACE}", "error")
        return deletion

    # -- a new run -------------------------------------------------------------------------------------
    def _again(self, info: RequestInfo) -> Optional[bool]:
        """``r``: the request run again, with the plan of its template run (``_rerun``) and no question. The history is
        read again now, as ``--rerun`` reads it (``_request_and_runs``): the summary may be minutes old, and a run that
        started since must refuse the rerun, one that ended since may be the template. True when the run was started
        (the item ends with its summary, as after ``n``); False when a run of the request is going on or none of its
        stored targets is one this cn accepts (said: the summary asks again); None when the request is gone or the
        history cannot be read (said: back to the list)."""
        store, error = self.module._open_store(self.ctx, write=False)
        if error:
            self._say(f"Ping history: {error}", "error")
            return None
        if store is None:  # the file is gone
            self._say("This request is no longer in the ping history.", "error")
            return None
        with store:
            try:
                current, _, runs = self.module._request_and_runs(store, info.key)
            except pm.StoreError as exc:
                self._say(f"Ping history: {exc}", "error")
                return None
        if current is None:
            self._say("This request is no longer in the ping history.", "error")
            return None
        going = self.module._going([current])
        if going:
            self._say(f"A run of these targets is going on ({pm._started_on(going[0], pm.time.time())}): f follows it, "
                      "wait until it ends to start another.", "error")
            return False
        return self.new_run(current, pm._rerun(pm.ph.short_id(current.key), runs)[0])

    def new_run(self, stored: Optional[RequestInfo], rerun: Optional[Rerun] = None) -> bool:
        """Item 6's target prompt and TCP question (or a recorded request's targets and ports), the earlier rounds,
        the period and the interval; then the run, its summary and "Press any key" (plan section 2.1). A ``rerun`` of
        the ``stored`` request takes its plan from it instead: every earlier round, no question (rerun plan, section 6),
        and its stored targets go through the validation of the command line (``_request``), not ``n``'s. True when
        the item is over; False when a rerun found no target this cn accepts (said, nothing started)."""
        logger = self.ctx.logger
        if pm.shutil.which("ping") is None:
            logger.error("'ping' command not found. Aborting.")
            pm.press_any_key(self.ctx)
            return True
        if stored is None:
            colors = self.colors
            pm.console.print(
                "\n"
                f"[{colors['description']}]Enter IPs/FQDNs/Subnets to watch, one per line.[/]\n"
                f"[{colors['header']} {colors['bold']}]Example formats[/]: 192.168.0.1, 2001:db8::1, example.com, "
                "192.168.0.0/24\n"
                f"[{colors['warning']}]Subnets will be expanded and every host IP will be pinged.[/]\n"
                f"[{colors['description']}]An empty line ends the list.[/]\n"
            )
            tokens, hosts = self.module._tokens(
                pm.bulk_ping._typed_lines(self.ctx), lambda target, reason: pm.bulk_ping._print_rejected(self.ctx, target, reason)
            )
            if not tokens:
                logger.info("Ping Monitor - No valid hosts to watch.")
                pm.press_any_key(self.ctx)
                return True
            ports = self.module._ask_tcp_ports(self.ctx, hosts)
            request = self.module._request_of(tokens, ports)
            source = None
        else:
            # Today's request of the stored targets: the same key while their expansion is the same; when it changed,
            # a new request, and the stored one is never written to (plan section 3.2).
            if rerun is None:
                request = self.module._request_of(stored.targets, stored.tcp_ports)
            else:  # as _cli_track: a token this cn refuses is named and left out, none usable is no run
                found = self.module._request(
                    stored.targets, stored.tcp_ports, lambda target, reason: pm.bulk_ping._print_rejected(self.ctx, target, reason))
                if found is None:
                    self._say(pm._capital(pm._NO_USABLE_TARGET), "error")
                    return False
                other, reason = self.module._going_as(self.ctx, stored, found)  # as _cli_rerun: B's runs, not A's
                if reason is not None:
                    self._say(f"Ping history: {reason}", "error")
                    return False
                if other is not None:
                    self._say(pm._capital(pm._going_as_text(stored, found, other, pm.time.time())) + "; nothing was started", "error")
                    return False
                request = found
            source = stored.newest_run.source if stored.newest_run is not None else None
        if stored is not None and rerun is not None:
            line, warning = self.module._rerun_notice(self.ctx, stored, rerun, request, line=True)
            self._say(str(line))
            if warning:
                self._say(warning, "warning")
            include, run_for, every = True, rerun.length, rerun.every
        else:
            include = self._earlier(request)
            run_for, every = self._period()
        now = pm.time.time()
        plan = pm.RunPlan(every=every, until=now + run_for if run_for else None, since=None if include else now,
                       source=source, require_history=rerun is not None)
        try:
            outcome = self.module._track(self.ctx, request, plan)
        except pm.AlreadyRunning as error:
            text = pm._admission_text(request, error.run, pm.time.time(), stored if rerun is not None else None)
            self._say(pm._capital(text) + "; nothing was started", "error")
            return False
        except pm.StoreError as error:
            self._say(f"Ping history: {error}", "error")
            return False
        self._report(outcome)
        return True

    def _earlier(self, request: Request) -> bool:
        """Whether to add the request's earlier rounds; asked only when the history holds some."""
        store, _ = self.module._open_store(self.ctx, write=False)  # an error shows in the run's summary
        if store is None:
            return False
        with store:
            try:
                info = store.request(request.key)
                others = [] if info is not None and info.rounds else store.other_ports(request.tokens, request.key)
            except pm.StoreError:
                return False
        if info is not None and info.rounds:
            self._say(f"These targets were pinged before: {pm._rounds(info.rounds)}, {pm._when(info.first_round)} to "
                      f"{pm._when(info.last_round)}.")
            return self._yes("Include them in the summary? [Y/n] ")
        if others:
            self._say(f"These targets were pinged before {' and '.join(pm._ports_text(ports) for ports in others)}; "
                      "those rounds are not included.")
        return False

    def _period(self) -> Tuple[Optional[float], Optional[float]]:
        """(how long, every) in seconds; (None, None) for one round."""
        while True:
            text = self._ask("Run for how long, e.g. 30m, 2h, 1d (Enter: one round): ")
            if not text:
                return None, None
            try:
                run_for = pm.ph.parse_duration(text).total_seconds()
            except ValueError as error:
                self._say(str(error), "error")
                continue
            if run_for >= pm.MIN_INTERVAL:
                break
            self._say(f"Run for at least {int(pm.MIN_INTERVAL)}s, or press Enter for one round.", "error")
        default = min(pm.DEFAULT_INTERVAL, run_for)
        while True:
            text = self._ask(f"Ping every, e.g. 30s, 5m (Enter: {pm._span(default)}): ")
            try:
                every = pm.ph.parse_duration(text).total_seconds() if text else default
            except ValueError as error:
                self._say(str(error), "error")
                continue
            if every < pm.MIN_INTERVAL:
                self._say(f"Ping at most every {int(pm.MIN_INTERVAL)}s.", "error")
            elif every > run_for:
                self._say(f"Ping at least once in the {pm._span(run_for)} of the run.", "error")
            else:
                return run_for, every

    def _report(self, outcome: RunOutcome) -> None:
        """The end of a run: its header line, the folded table, the report sheet, "Press any key"."""
        if outcome.store_error:
            self._say(f"Ping history: {outcome.store_error}", "error")
        tracker = outcome.tracker
        if not outcome.rounds:
            self._say(pm._NO_ROUND)
        else:
            first, last = outcome.first, tracker.last_round
            if outcome.rounds == 1:
                line = f"1 round at {pm._clock(first)} UTC"
            else:
                line = f"{pm._rounds(outcome.rounds)} from {pm._clock(first)} to {pm._clock(last, first)} UTC"
            if outcome.interval:
                line += f", every {pm._span(outcome.interval)}"
            if outcome.earlier:
                line += f" + {outcome.earlier:,} earlier round{'' if outcome.earlier == 1 else 's'}"
            answering = sum(1 for char in tracker.cells() if char in pm.ph.SEEN)
            line += (f" · {len(tracker.summaries())} of {len(outcome.request.hosts)} hosts seen · {answering} answering "
                     "in the last round")
            if outcome.late:
                line += f" · {pm._rounds(outcome.late)} started late"
            self._say(line)
        if tracker.rounds:
            pm.print_table_data(self.ctx, {pm.SHEET: self.module._display_rows(outcome)})
        self.module._save_report_rows(self.ctx, self.module._seen_rows(outcome, "report"))
        pm.press_any_key(self.ctx)


from cn_tool.modules import ping_monitor as pm  # noqa: E402  (last: the home imports this file while it is itself imported)
