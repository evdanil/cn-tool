# modules/ping_monitor_run.py
"""
The Ping Monitor's run loop: one run of a plan (``_Run``) with its clock, its background lookups and the terminal
of a controlled run, the rows and texts a run and a follow share, and ``cn monitor --follow`` (``_Follow``).

A part of ``cn_tool/modules/ping_monitor.py``, the home: the one namespace that the tests, the web UI and the loader
know. This file holds code moved out of it, and reads every module-level name of the home through the home module
when it runs: ``pm.time.monotonic()``, ``pm.console``, ``pm._clock(…)``, a name defined in this file included. A name
a test replaces on ``ping_monitor`` is then the one this code sees. So this file imports nothing but ``typing`` names
and, in its last line, the home; it uses ``pm.`` inside functions only (either file can be imported first); and the
home imports every definition back, so ``ping_monitor._NAME`` is the object defined here. The rules are held by
``tests/test_modules_ping_monitor_layout.py`` (docs/plans/release-speed.md, section 10.2).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from cn_tool.core.base import ScriptContext
    from cn_tool.core.operation import OperationControl
    from cn_tool.modules.ping_monitor import MonitorObserver, PingMonitorModule, Request, Row, RunOutcome, RunPlan
    from cn_tool.utils import ping_grid
    from cn_tool.utils import ping_history as ph
    from cn_tool.utils.ping_store import PingStore, RequestInfo, StoredRound


# --- running rounds ----------------------------------------------------------------------------------------

class _Background:
    """
    ``call(*args)`` on a daemon thread, its answer (or its exception) handed over by ``result``. ``concurrent.futures``
    joins its workers when Python exits, so a lookup it ran that waits on the resolver would keep ``cn monitor`` alive
    after ``q``, a stop or the second Ctrl+C; a daemon thread is left behind instead.
    """

    def __init__(self, call: Callable[..., Any], *args: Any) -> None:
        self.done = pm.threading.Event()
        self._answer: Any = None
        self._error: Optional[BaseException] = None
        pm.threading.Thread(target=self._run, args=(call, args), daemon=True).start()

    def _run(self, call: Callable[..., Any], args: Tuple[Any, ...]) -> None:
        try:
            self._answer = call(*args)
        except BaseException as error:  # raised again in the caller's thread, as a pool's Future does
            self._error = error
        finally:
            self.done.set()

    def result(self) -> Any:
        """The answer, once the call is done; its exception is raised here."""
        self.done.wait()
        if self._error is not None:
            raise self._error
        return self._answer


class _RunClock:
    """A run's clock: the wall clock, except that it never runs backwards. A step back (an NTP step, ``date``) is
    absorbed, so the rounds of a run are stored in the order they ran; a step forward (a suspend) is kept, so the gap
    shows and a run carried past its end ends. The run's end is on it too; the heartbeat stays on the wall clock,
    which other processes compare."""

    def __init__(self) -> None:
        self.offset = 0.0
        self.last: Optional[Tuple[float, float]] = None  # (run time, monotonic time) of the last reading

    def now(self) -> float:
        reading, ticks = pm.time.time() + self.offset, pm.time.monotonic()
        if self.last is not None:
            expected = self.last[0] + (ticks - self.last[1])
            if reading < expected:
                self.offset += expected - reading
                reading = expected
        self.last = (reading, ticks)
        return reading


class _ControlledTerminal:
    """Event-backed stop and wait adapters; no terminal resources are opened."""

    enabled = False

    def __init__(self, control: OperationControl) -> None:
        self.control = control

    @property
    def stopped(self) -> bool:
        return self.control.stop.is_set()

    @property
    def reason(self) -> Optional[str]:
        return "stop" if self.stopped else None

    def poll(self, timeout: float) -> None:
        self.control.stop.wait(timeout)
        return None

    def note(self, line: Any) -> None:
        pass


class _Run:
    """One run of a plan (plan section 4): the loop, its store writes and its live view. A store that fails is
    closed and the run goes on without it; the summary says so (exit 3)."""

    def __init__(self, module: PingMonitorModule, ctx: ScriptContext, request: Request, plan: RunPlan,
                 *, control: Optional[OperationControl] = None, observer: Optional[MonitorObserver] = None) -> None:
        self.control, self.observer = control, observer
        self.module = module
        self.ctx = ctx
        self.request = request
        self.plan = plan
        self.index = request.index()
        self.blocks = request.blocks()
        self.colors = pm.get_global_color_scheme(ctx.cfg)
        self.store: Optional[PingStore] = None
        self.admitted = False
        self.probe_exception = False
        self.run_id = pm.uuid.uuid4().hex
        self.view = "grid"
        self.clock = pm._RunClock()
        self.started = 0.0
        self.without_own: Optional[ph.Tracker] = None  # a one-round run's earlier rounds without its start
        self.names_written: Dict[str, Tuple[str, str]] = {}  # the Infoblox names this run recorded (ledger D-202)
        self.names_pending: Dict[str, Tuple[str, str]] = {}  # changes a failed write left: written with the next round
        self.names_context = getattr(observer, "round_names_context", None)
        self.names_view = getattr(observer, "names_view", None)
        self.view_written = self.view_pending = None
        self.first_round: Optional[int] = None
        self.names_round: Optional[Tuple[int, Sequence[str], Mapping[str, Row]]] = None
        self.names_failed = False
        self.outcome = pm.RunOutcome(request, pm.ph.Tracker(request.hosts, request.ports), interval=plan.every, running=True)
        self.probes, self.probe_notes = pm.bulk_ping.probe_count(ctx, tcp=bool(request.ports))  # a reload: the next run

    # -- the store ---------------------------------------------------------------------------------------
    def _store_call(self, call: Callable[[PingStore], Any]) -> Any:
        """A store operation, or None without a store; a failure closes the store and is kept for the summary."""
        if self.store is None:
            return None
        try:
            return call(self.store)
        except pm.StoreError as error:
            self.outcome.store_error = self.outcome.store_error or str(error)
            self._close()
            return None

    def _close(self) -> None:
        store, self.store = self.store, None
        if store is not None:
            store.close()

    def _open(self) -> None:
        """Open the store, prune it, read the earlier rounds, then start the run's row (and the request's, when new)."""
        self.store, error = self.module._open_store(self.ctx, write=True)
        if error:
            self.outcome.store_error = error
            return
        days = self.ctx.cfg.get("ping_history_days")
        days = max(int(pm.DEFAULT_PING_HISTORY_DAYS if days is None else days), 1)
        self._store_call(lambda store: store.prune(self.started, days))
        request = self.request
        # The earlier rounds first, under the request's id when the history holds it (a new request has none): the
        # run's row goes in after them with its first heartbeat, so however long they take to read it is never lost.
        known = self._store_call(lambda store: store.request(request.key))
        if known is not None:
            self._store_call(lambda store: self._earlier(store, known.id))
        # The request and the run in one transaction: another process's prune never finds the request without a run.
        admitted = self._store_call(lambda store: store.admit_run(
            request.key, request.tokens, request.ports, request.hosts, self.run_id, going_on=self.module._going_on,
            source=self.plan.source,
            started=self.started, interval=self.plan.every, until=self.plan.until, host=pm.socket.gethostname(),
            pid=pm.os.getpid(), heartbeat=pm.time.time(),
        ))
        self.admitted = admitted is not None

    def _earlier(self, store: PingStore, request_id: int) -> None:
        """Fold the request's rounds from before this run (from ``since`` on) into a new tracker, from one snapshot (the
        starts and the rounds of one history, whatever another run commits or prunes meanwhile)."""
        with store.snapshot():
            self._fold_earlier(store, request_id)

    def _fold_earlier(self, store: PingStore, request_id: int) -> None:
        through = store.last_round_id()
        starts = store.round_starts(request_id, since=self.plan.since, before=self.started, through=through)
        if not starts:
            return
        outcome, hosts, ports = self.outcome, self.request.hosts, self.request.ports
        cron = [start for start, interval in starts if interval is None]
        trackers = [pm.ph.Tracker(hosts, ports, pm.ph.expected_spacing(cron))]
        if self.plan.every is None:
            # A one-round run counts its own start too (its round is stored there), so its summary reads the rounds as
            # --show will. One stopped before its round leaves no start to count: the same rounds go into a tracker
            # without it, which _without_own_start takes, so neither another run's commit nor a prune changes them.
            own = pm.ph.expected_spacing(cron + [self.started])
            if own != trackers[0].one_round_spacing:
                trackers.insert(0, pm.ph.Tracker(hosts, ports, own))
        earlier, tcp_open = 0, False
        last: Optional[StoredRound] = None
        for stored in pm._stored_rounds(store, request_id, since=self.plan.since, before=self.started, through=through):
            rnd = pm._stored_round(stored)
            for tracker in trackers:
                tracker.add(rnd)
            earlier += 1
            tcp_open = tcp_open or pm._tcp_open(stored.rows)
            last = stored
        # Only a read that ended: one that failed half way leaves the run without its earlier rounds, both ways.
        outcome.tracker, outcome.earlier, outcome.tcp_open = trackers[0], earlier, tcp_open
        self.without_own = trackers[1] if len(trackers) > 1 else None
        if last is not None:
            outcome.last_rows = pm._latest_from(self.request, last)

    def _without_own_start(self) -> None:
        """A one-round run that recorded no round (a stop came first) leaves no start for --show to count: its summary
        takes the earlier rounds as folded without it, from the start's own read."""
        if self.without_own is not None and not self.outcome.rounds:
            self.outcome.tracker = self.without_own

    # -- the loop ----------------------------------------------------------------------------------------
    def go(self) -> RunOutcome:
        outcome, logger = self.outcome, self.ctx.logger
        status = "failed"
        try:
            # The stop handlers come first: a Ctrl+C while the history opens (a lock wait, a long history) only asks
            # the run to stop. The keys and the live view come after the start's warnings.
            terminal = pm._ControlledTerminal(self.control) if self.control is not None else None
            with (pm.nullcontext(terminal) if terminal is not None else pm.ping_live.StopSignals()) as stop:
                self.started = self.clock.now()
                self._open()
                if (self.control is not None or self.plan.require_history) and outcome.store_error:
                    raise pm.StoreError(outcome.store_error)
                if self.observer is not None:
                    self.observer.on_started(self.run_id)
                every = self.plan.every
                logger.info(
                    "Ping Monitor - run %s of %s: %d hosts, %s, %d earlier rounds", self.run_id,
                    self.request.short_id, len(self.request.hosts), f"every {pm._span(every)}" if every else "one round",
                    outcome.earlier,
                )
                if terminal is None:
                    self._warn_overrun()
                    with pm.ping_live.Keys() as keys, pm.ping_live.LiveScreen(self.colors) as screen:
                        self._loop(stop, keys, screen)
                else:
                    self._loop(stop, terminal, terminal)
                self._without_own_start()
            outcome.stop_reason = stop.reason
            status = "failed" if self.probe_exception else "stopped" if stop.reason else "finished"
        except (KeyboardInterrupt, SystemExit):  # the second Ctrl+C: main's handler exits; the run ends as stopped
            status = "stopped"
            raise
        finally:
            outcome.running = False
            try:
                try:
                    if self.admitted:
                        try:
                            if self.names_round is not None:
                                self._record_names(*self.names_round)
                        finally:
                            self._end(status)
                except (KeyboardInterrupt, SystemExit):  # a second Ctrl+C while the end is written: written still
                    self._end(status)
                    raise
            finally:
                self._close()
                logger.info("Ping Monitor - run %s %s after %d rounds", self.run_id, status, outcome.rounds)
        return outcome

    def _end(self, status: str) -> None:
        self._store_call(lambda store: store.end_run(self.run_id, ended=self.clock.now(), status=status))

    def _warn_overrun(self) -> None:
        """Before the first round: ``probe_count``'s notes, then one warning when a round is likely to outlast the interval (4.2)."""
        for note in self.probe_notes:
            pm._say(f"cn: monitor: {note}")
        if not self.plan.every:
            return
        hosts = len(self.request.hosts)
        per_batch = pm.BATCH_ESTIMATE
        if pm.oscompat.is_macos() and any(":" in host for host in self.request.hosts):
            per_batch = pm.MACOS_IPV6_BATCH_ESTIMATE
        estimate = pm.math.ceil(hosts / self.probes) * per_batch
        if estimate > self.plan.every:
            pm._say(f"about {hosts:,} hosts: a round takes up to {estimate:.0f} s, longer than the "
                 f"{pm._span(self.plan.every)} interval; slots will be skipped.")

    def _loop(self, stop: Any, keys: Any, screen: Any) -> None:
        every, slot = self.plan.every, 0
        while not stop.stopped:
            if self.plan.until is not None and self.clock.now() >= self.plan.until:
                return  # past its end (a suspend, or a start that outlasted --for): it ends, no round more (4.2)
            if not self._round(slot, stop, keys, screen):
                return
            if every is not None:
                following = max(slot + 1, pm.math.ceil((self.clock.now() - self.started) / every))
                last = following if self.plan.until is None else min(following, pm._slots(self.started, every, self.plan.until))
                self.outcome.late += max(last - slot - 1, 0)  # overrun slots, never those past the end
            if self.observer is not None:
                self.observer.on_round(self.run_id, self.outcome.rounds, self.outcome)
            if every is None or self.probe_exception:
                return
            slot = following
            next_at = self.started + slot * every
            if self.plan.until is not None and next_at >= self.plan.until:
                return
            self._wait(next_at, stop, keys, screen)

    def _wait(self, until: float, stop: Any, keys: Any, screen: Any) -> None:
        """Wait for the next slot in slices, minding the keys and the stop request, with the countdown drawn. The
        wait is at most one interval of the monotonic clock, and ends early when the run's clock jumps past the slot
        (a suspend)."""
        if self.observer is not None:
            on_wait = getattr(self.observer, "on_wait", None)
            if on_wait is not None:
                # The slot on the wall clock: what is left on the run's clock (which leads it after a step back), from now.
                on_wait(pm.time.time() + (until - self.clock.now()))
            self.observer.on_status("waiting", 0, 0)
        deadline = pm.time.monotonic() + min(until - self.clock.now(), self.plan.every or 0.0)
        while not stop.stopped:
            remaining = min(deadline - pm.time.monotonic(), until - self.clock.now())
            if remaining <= 0:
                return
            self._key(keys.poll(min(pm.SLICE, remaining)), stop)
            self._draw(screen, {}, next_in=deadline - pm.time.monotonic())

    def _key(self, key: Optional[str], stop: Any) -> None:
        if key == "q":
            stop.stop("key")
        elif key == "\x03":  # Windows can hand a Ctrl+C over as a character
            stop.interrupt()
        elif key == "v":
            self.view = "table" if self.view == "grid" else "grid"

    def _address_targets(self, hosts: List[str], stop: Any, keys: Any,
                         screen: Any) -> Optional[Tuple[List[Tuple[str, str]], List[str]]]:
        """
        ``_address_targets`` a batch of hosts at a time (one wave of parallel lookups each), on a daemon thread
        (``_Background``). This thread meanwhile reads the keys every ``RESOLVE_POLL`` and writes a heartbeat once
        ``RESOLVE_BEAT`` has passed, however long a lookup waits on the resolver, so the run stays live (``run_state``)
        and the store is never touched from another thread. None when a stop came: the round is dropped before any
        ping, and a lookup still waiting is left behind (it never holds the process open).
        """
        targets: List[Tuple[str, str]] = []
        unresolvable: List[str] = []
        if self.observer is not None:
            self.observer.on_status("resolving", 0, len(hosts))
        beat = pm.time.monotonic()
        for start in range(0, len(hosts), pm.bulk_ping.BATCH_SIZE):
            lookups = pm._Background(self.module._address_targets, hosts[start:start + pm.bulk_ping.BATCH_SIZE])
            while True:
                done = lookups.done.wait(pm.RESOLVE_POLL)
                key = keys.poll(0)
                self._key(key, stop)
                if stop.stopped:
                    return None
                if key == "v" or not done:  # the round's header, not the wait's, while a lookup waits; v at once
                    self._draw(screen, {}, done=0, total=len(hosts))
                now = pm.time.monotonic()
                if now - beat >= pm.RESOLVE_BEAT:
                    beat = now
                    self._store_call(lambda store: store.heartbeat(self.run_id, pm.time.time()))
                if done:
                    break
            found, gone = lookups.result()
            targets += found
            unresolvable += gone
            if self.observer is not None:
                self.observer.on_status("resolving", min(start + pm.bulk_ping.BATCH_SIZE, len(hosts)), len(hosts))
        return targets, unresolvable

    def _round(self, slot: int, stop: Any, keys: Any, screen: Any) -> bool:
        """One round: resolve the names, sweep batch by batch (drawing each), then record it. False when a stop came
        while it pinged: the round in flight is dropped, since its hosts not pinged yet would read as silent, and a
        signal reaches the pings of the batch in flight too, cutting their results short (plan section 4.4). Once
        every host is pinged (after the last batch) the round is complete: a stop then (``q``, read between batches,
        or a signal during ``process_data`` or the save) keeps it, and the loop ends."""
        outcome, ports, logger, hosts = self.outcome, self.request.ports, self.ctx.logger, self.request.hosts
        begun = self.clock.now()
        # A one-round run is one sample of the cron spacing, at its start (as _fold_earlier counted it): its round is
        # stored there, so a slow start reads the periods as --show will (each host keeps its own batch time).
        round_started = self.started if self.plan.every is None else begun
        resolved = self._address_targets(hosts, stop, keys, screen)
        if resolved is None:
            return False
        targets, unresolvable = resolved
        pending: Dict[int, str] = {self.index[name]: "?" for name in unresolvable}
        rows: Dict[str, Row] = {name: pm.bulk_ping._row(name, "", pm.ph.NO_SUCH_HOST, ports) for name in unresolvable}
        times: Dict[str, float] = {}
        if self.observer is not None:
            self.observer.on_status("probing", 0, len(targets))
        try:
            if self.control is None:
                sweep = self.module._sweep(targets, logger, ports, self.plan.icmp, probes=self.probes)
            else:
                sweep = self.module._sweep(targets, logger, ports, self.plan.icmp, control=self.control, probes=self.probes)
        except pm.bulk_ping.PingCleanupError:
            raise  # An unreaped child is a distinct cleanup failure, not a finished sweep.
        except OSError:
            if self.control is None:
                raise
            self._controlled_probe_failure()
            return False
        self._draw(screen, pending, done=0, total=len(targets))
        while True:
            if stop.stopped and len(times) < len(targets):  # its hosts not pinged yet would read as silent
                sweep.close()
                return False
            batch_started = self.clock.now()
            try:
                batch = next(sweep, None)
            except pm.bulk_ping.PingCleanupError:
                raise  # Preserve the failure when a started child could not be reaped.
            except OSError:
                if self.control is None:
                    raise
                self._controlled_probe_failure()
                if len(times) == len(targets):
                    break  # Every probe crossed the existing complete-round boundary.
                return False
            if batch is None:
                if len(times) < len(targets):
                    return False
                break
            if stop.stopped:  # a signal while this batch pinged (keys are read after it): its pings got it too
                sweep.close()
                return False
            for row in batch[1]:
                rows[row["Host"]], times[row["Host"]] = row, batch_started
                pending[self.index[row["Host"]]] = pm.ph.observation(row, ports)
            self._store_call(lambda store: store.heartbeat(self.run_id, pm.time.time()))
            self._key(keys.poll(0), stop)
            self._draw(screen, pending, done=len(times), total=len(targets), rows=rows, times=times)
            if self.observer is not None:
                self.observer.on_status("probing", len(times), len(targets))

        outcome.unresolved.update(unresolvable)
        outcome.resolved.update(host for host, address in targets if host != address)
        ordered = self.module.execute_hook("process_data", self.ctx, [rows[host] for host in hosts if host in rows])
        by_host = {row["Host"]: row for row in ordered}
        observations = "".join(pm.ph.observation(by_host[host], ports) if host in by_host else "." for host in hosts)
        seen = {host: by_host[host] for host, char in zip(hosts, observations) if char in pm.ph.SEEN}
        record = [
            pm.ResultRow(host, str(row.get("Address", "")), times.get(host, round_started), str(row.get("Result", "")),
                      {port: str(row.get(f"TCP {port}", "")) for port in ports} if ports else None)
            for host, row in seen.items()
        ]
        round_id = self._store_call(lambda store: store.record_round(self.run_id, round_started, observations, record))
        if round_id is not None:
            if self.first_round is None:
                self.first_round = round_id
            if self.names_context is not None or self.names_view is not None:
                self.names_round = (round_id, hosts, by_host)
            self._record_names(round_id, hosts, by_host)
        ended = self.clock.now()
        self._store_call(lambda store: store.heartbeat(self.run_id, pm.time.time(), round_seconds=ended - begun))

        rnd = pm.ph.Round(round_started, self.plan.every, observations, seen,
                       {host: times.get(host, round_started) for host in seen})
        for change in outcome.tracker.add(rnd):
            screen.note(pm._change_line(change))
        outcome.rounds += 1
        outcome.first = round_started if outcome.first is None else outcome.first
        outcome.last_rows = pm._latest(self.request, observations, by_host)  # a host the hook dropped too
        outcome.probe_failed = outcome.probe_failed or any(pm.bulk_ping._probe_failed(row, ports) for row in ordered)
        outcome.tcp_open = outcome.tcp_open or any(row.get(f"TCP {port}") == "open" for row in ordered for port in ports)
        logger.debug("Ping Monitor - round %d (slot %d) of run %s: %d of %d seen in %.1f s", outcome.rounds, slot,
                     self.run_id, len(seen), len(hosts), ended - begun)
        return True

    def _record_names(self, round_id: int, hosts: Sequence[str], by_host: Mapping[str, Row]) -> None:
        """After the round committed, the Infoblox names of its addresses that differ from what the run last recorded
        (ledger D-202), in the extra file's own short transaction (``PingStore.record_names``). The observer's optional
        ``round_names(hosts, rows)`` (the web Monitor, once a names lookup was asked for it) answers ``{address: (name,
        description)}`` for those it knows, or None when nothing can have changed; without it, nothing is written. A
        failure costs that round its names, never the run its history: the run keeps the changes and writes them with
        the next round, also when the observer then answers None."""
        if self.store is None:
            return
        details = self.names_context(hosts, by_host) if self.names_context is not None else None
        if details is not None:
            found, view, from_first = details
        else:
            ask = getattr(self.observer, "round_names", None)
            if ask is None and self.names_view is None:
                return
            found = ask(hosts, by_host) if ask is not None else None
            view, from_first = (self.names_view() if self.names_view is not None else None), False
        changed = dict(self.names_pending) if self.view_pending == view else {}
        new_view = view if view != self.view_written else None
        if new_view is not None:
            # Also clear addresses absent in this round, in case a name target resolves to one again later.
            changed.update({address: ("", "") for address, cells in self.names_written.items()
                            if cells != ("", "") and address not in changed})
        for address, cells in (found or {}).items():  # (a pending change the session has since undone is dropped)
            if self.names_written.get(address) != cells:
                if self.names_written.get(address) is not None or cells != ("", ""):
                    changed[address] = cells
                else:
                    changed.pop(address, None)
            else:
                changed.pop(address, None)
        if not changed and new_view is None:
            return
        if from_first and not self.names_written and self.view_written is None and self.first_round is not None:
            round_id = self.first_round
        try:
            if new_view is None:
                self.store.record_names(self.run_id, round_id, changed)
            else:
                self.store.record_names(self.run_id, round_id, changed, view=new_view)
        except pm.StoreError as error:
            if not self.names_failed:  # once a run: the history goes on, and so do the next tries
                self.ctx.logger.warning("Ping Monitor - the Infoblox names of a round were not recorded: %s", error)
            self.names_failed, self.names_pending = True, changed
            self.view_pending = view
            return
        self.names_pending = {}
        self.names_written.update(changed)
        if new_view is not None:
            self.view_written = new_view

    def _controlled_probe_failure(self) -> None:
        """Keep earlier complete rounds after an in-flight controlled sweep fails."""
        self.ctx.logger.exception("Ping Monitor probe failed")
        self.outcome.probe_failed = True
        self.probe_exception = True

    # -- the live view ---------------------------------------------------------------------------------
    def _draw(self, screen: Any, pending: Dict[int, str], *, next_in: Optional[float] = None,
              done: Optional[int] = None, total: Optional[int] = None, rows: Optional[Mapping[str, Row]] = None,
              times: Optional[Mapping[str, float]] = None) -> None:
        if not screen.enabled:
            return
        width, height = screen.size
        screen.show(pm.frame(
            self.request, self.blocks, self.outcome.tracker, pending, width=width, height=height, view=self.view,
            header=self._header(next_in, done, total, width),
            footer="q: stop and show the summary · v: table · Ctrl+C: same as q", rows=rows, times=times,
        ))

    def _header(self, next_in: Optional[float], done: Optional[int], total: Optional[int], width: int) -> str:
        """``Ping Monitor · sites.txt · round 15 of up to 120 · 09:15:00 UTC · every 1m until 11:00:00 · next round
        in 42 s`` (``: 300 of 1,024 pinged`` while a round is going on), without its least useful parts when it is
        wider than the screen."""
        plan, outcome = self.plan, self.outcome
        rounds = f"round {outcome.rounds + (1 if done is not None else 0)}"
        if plan.every and plan.until is not None:
            rounds += f" of up to {pm._slots(self.started, plan.every, plan.until)}"
        if done is not None:
            rounds += f": {done:,} of {total:,} pinged"
        now = self.clock.now()
        parts = [(pm.SHEET, 1), (plan.source or self.request.short_id, 5), (rounds, 7), (f"{pm._clock(now)} UTC", 2)]
        if plan.every:
            every = f"every {pm._span(plan.every)}" + (f" until {pm._clock(plan.until, now)}" if plan.until else "")
            parts.append((every, 3))
        if outcome.late:
            parts.append((f"{outcome.late} started late", 4))
        if next_in is not None:
            parts.append((f"next round in {max(0, pm.math.ceil(next_in))} s", 6))
        return pm._fit_parts(parts, width)


def _blank_row(host: str, ports: Sequence[int], **values: str) -> Row:
    """A row of the menu's table with the ``seen`` section's columns, empty but for ``host`` and ``values``."""
    row: Row = {"Host": host, "Address": "", "Latest": ""}
    row.update({f"TCP {port}": "" for port in ports})
    row.update({"First seen": "", "Last seen": "", "Seen": "", "Online": ""})
    row.update(values)
    return row


def _period(start: float, end: float) -> str:
    """``2026-10-08 22:00–23:30``, with the end's date too when it falls on another day (UTC)."""
    first = pm.datetime.fromtimestamp(start, tz=pm.timezone.utc)
    last = pm.datetime.fromtimestamp(end, tz=pm.timezone.utc)
    return first.strftime("%Y-%m-%d %H:%M") + "–" + last.strftime("%H:%M" if pm._day(start) == pm._day(end) else "%Y-%m-%d %H:%M")


def _count(count: int, word: str) -> str:
    """``1 run``, ``3 runs``, ``1,204 rounds``."""
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def _rounds(count: int) -> str:
    return pm._count(count, "round")


def _ports_text(ports: Sequence[int]) -> str:
    return f"with TCP {','.join(str(port) for port in ports)}" if ports else "without TCP"


def _change_line(change: ph.Change) -> ping_grid.Line:
    """``09:14:02  10.1.2.7  went silent``: the line a change leaves above the frame."""
    style = pm.ping_grid.STYLES.get(change.observation, "text") if change.seen else "warning"
    return [(f"{pm._clock(change.time)}  ", "dim"), (change.host, "label"), (f"  {change.text}", style)]


class _Follow:
    """``--follow``: the live view of the rounds another process records, read from the store every
    ``FOLLOW_POLL`` seconds, until that run ends, ``q`` or Ctrl+C; the followed run goes on (plan section 2.4)."""

    def __init__(self, module: PingMonitorModule, ctx: ScriptContext, store: PingStore, info: RequestInfo,
                 outcome: RunOutcome, since: Optional[float]) -> None:
        self.module, self.ctx, self.store, self.info, self.outcome = module, ctx, store, info, outcome
        self.since = since
        self.blocks = outcome.request.blocks()
        self.view = "grid"

    def go(self) -> RunOutcome:
        """Follow until the run ends, ``q`` or Ctrl+C; the outcome it ends with (read again when needed)."""
        colors = pm.get_global_color_scheme(self.ctx.cfg)
        with pm.ping_live.StopSignals() as stop, pm.ping_live.Keys() as keys, pm.ping_live.LiveScreen(colors) as screen:
            while True:
                self._draw(screen)
                polled_at = pm.time.monotonic()  # a step of the wall clock never stalls the reads
                while not stop.stopped and pm.time.monotonic() - polled_at < pm.FOLLOW_POLL:
                    key = keys.poll(pm.SLICE)
                    if key == "q":
                        stop.stop("key")
                    elif key == "\x03":
                        stop.interrupt()
                    elif key == "v":
                        self.view = "table" if self.view == "grid" else "grid"
                        self._draw(screen)
                if stop.stopped:
                    self._read_more(screen)  # what was recorded since the last read: the summary is the history now
                    return self.outcome
                if not self._read_more(screen):
                    self._draw(screen, ended=True)
                    return self.outcome

    def _read_more(self, screen: Any) -> bool:
        """The rounds committed since the last read, and whether a run of the request goes on. The state and the
        rounds come from one snapshot: a run that records its last round and ends, or one that starts and records its
        first, is seen as it was at one moment, its rounds with it."""
        changes: List[ph.Change] = []
        with self.store.snapshot():
            current = self.store.request(self.info.key)
            live_runs = self.module._live_runs(current)
            read_before = self.outcome.last_id
            named_again = current is not None and current.id != self.info.id  # pruned, then named again by a run
            if named_again:
                self.info = current
            if (named_again or self._pruned()
                    or not self.module._take_stored(self.outcome, self.store, self.info.id, self.since,
                                                    note=changes.append)):
                # The window read again: the changes of the rounds recorded since the last read, from that read, once.
                changes = []
                self.outcome = self.module._read(self.store, current or self.info, since=self.since,
                                                 note=changes.append, note_after=read_before)
        for change in changes:
            screen.note(pm._change_line(change))
        self.outcome.running, self.outcome.live_runs = bool(live_runs), live_runs
        return bool(live_runs)

    def _pruned(self) -> bool:
        """Whether another run's prune took rounds the follower folded in: the window's oldest round is younger than
        the first it holds (the request keeps its id, so no new round tells)."""
        first = self.outcome.tracker.first_round
        if first is None:
            return False
        oldest = self.store.oldest_round_start(self.info.id, since=self.since)
        return oldest is None or oldest > first

    def _draw(self, screen: Any, ended: bool = False) -> None:
        if not screen.enabled:
            return
        width, height = screen.size
        tracker = self.outcome.tracker
        parts = [pm.SHEET, f"following {pm.ph.short_id(self.info.key)}", f"round {tracker.rounds}"]
        parts.append(f"last round {pm._clock(tracker.last_round)} UTC" if tracker.last_round is not None else "no round yet")
        if ended:
            parts.append("the run has ended")
        screen.show(pm.frame(
            self.outcome.request, self.blocks, tracker, {}, width=width, height=height, view=self.view,
            header=" · ".join(parts), footer="q: stop following (the run goes on) · v: table · Ctrl+C: same as q",
        ))


from cn_tool.modules import ping_monitor as pm  # noqa: E402  (last: the home imports this file while it is itself imported)
