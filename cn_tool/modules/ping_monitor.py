# modules/ping_monitor.py
"""
Menu item m and ``cn monitor``: ping a request round after round, record every round in the ping history, and
summarise what was seen; list, show and follow what was recorded (docs/plans/2026-10-ping-monitor-plan.md), delete a
recorded request or all of them (docs/plans/2026-10-ping-history-management-plan.md), and run a recorded request again
(docs/plans/2026-10-ping-monitor-rerun-plan.md).

``PingMonitorModule`` is ``BulkPingModule`` with its own menu item and command: target parsing, name resolution and
the ping and TCP probes are inherited, and ``_sweep`` gives a round batch by batch. The model is
``utils/ping_history.py``, the store ``utils/ping_store.py``, the grid ``utils/ping_grid.py`` and the terminal
``utils/ping_live.py``.

This file is the home of the module: its one namespace, which the tests, the web UI and the loader know. The run loop
(``ping_monitor_run.py``), the menu (``ping_monitor_menu.py``) and the table view (``ping_monitor_view.py``) are parts
beside it. A part reads this file's names through this module when it runs (``pm.time``), and this file imports every
definition of a part back, so each is still ``ping_monitor._NAME``. An import marked ``# noqa: F401`` is read by a part
or by a test, not by the code of this file: it stays (``tests/test_modules_ping_monitor_layout.py``).
"""
from __future__ import annotations

import argparse
import math
import os  # noqa: F401
import re  # noqa: F401
import shutil
import socket
import threading  # noqa: F401
import time
import uuid  # noqa: F401
from dataclasses import dataclass, field
from contextlib import nullcontext  # noqa: F401
from datetime import datetime, timezone
from pathlib import Path
from typing import (
    Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping,
    NamedTuple,  # noqa: F401
    Optional, Protocol, Sequence, Set, Tuple,
)

from rich.cells import cell_len, set_cell_size  # noqa: F401
from rich.markup import escape

from cn_tool.core.base import CliResult, ScriptContext, cli_exit_code
from cn_tool.core.operation import OperationControl
from cn_tool.modules import bulk_ping
from cn_tool.utils import auth, oscompat, ping_grid, ping_live
from cn_tool.utils import ping_history as ph
from cn_tool.utils.cli_input import read_objects
from cn_tool.utils.config import DEFAULT_PING_HISTORY_DAYS  # noqa: F401
from cn_tool.utils.config_history import format_time, since_time
from cn_tool.utils.display import (
    console, get_global_color_scheme,
    print_table_data,  # noqa: F401
    table_columns,
)
from cn_tool.utils.file_io import queue_save
from cn_tool.utils.ping_coverage import read_coverage, unseen_rows
from cn_tool.utils.ping_store import (
    AlreadyRunning, Deletion, PingStore, RequestInfo, ResultRow, RunInfo, StoreError, StoredRound, id_problem,
)
from cn_tool.utils.user_input import (
    press_any_key,  # noqa: F401
    read_user_input,
)

# The parts. Each imports this module in its last line, so it may be imported here before anything is defined.
from cn_tool.modules.ping_monitor_menu import _Menu
from cn_tool.modules.ping_monitor_menu import _CLEARED  # noqa: F401
from cn_tool.modules.ping_monitor_run import _Background, _Follow, _Run, _blank_row, _count, _rounds
from cn_tool.modules.ping_monitor_run import _ControlledTerminal, _RunClock, _change_line, _period, _ports_text  # noqa: F401
from cn_tool.modules.ping_monitor_view import _crop, _fit, _legend_lines, _table_legend, _table_lines, _table_rows
from cn_tool.modules.ping_monitor_view import _Column, _FIXED, _FLAG_WIDTH, _GAP, _HOST_FLOOR, _HOST_LEAST, _LATEST_WIDTH, _TABLE_NOTE  # noqa: F401
from cn_tool.modules.ping_monitor_view import _TableRow, _cells_line, _clip, _fit_parts, _flag_style, _table_columns  # noqa: F401

Row = Dict[str, Any]
UserInput = Tuple[str, str, List[str]]

MIN_INTERVAL = 10.0  # seconds: a sane floor, not a safety limit (an overrun skips slots instead)
DEFAULT_INTERVAL = 60.0  # --for without --every
RESOLVE_BEAT = 10.0  # seconds between heartbeats while a round's names resolve, well inside run_state's 60 s
RESOLVE_POLL = 0.5  # real seconds between looks at the keys and the clock while a batch of lookups runs
FOLLOW_POLL = 2.0  # seconds between two reads of the store while following another run
SLICE = 0.5  # the longest wait without looking at the keys and the stop request
SHEET = "Ping Monitor"
TABLE_PERIODS = 3  # online periods the table shows; JSON, CSV and the report get all
BATCH_ESTIMATE = 3.0  # seconds a batch takes, for the warning before the first round
MACOS_IPV6_BATCH_ESTIMATE = 9.0
_FRAME_LINES = 5  # the frame's lines around the grid but the legend: header, counters, two blank lines, footer
CHANGE_LINES = 3  # the change lines printed above the frame that the screen keeps in view (plan section 2.4)
LIST_SHOWN = 20  # requests the menu lists; cn monitor --list lists every one
RUNS_SHOWN = 5  # runs a summary's header names one by one; one-round runs are counted
DISPLAY_THRESHOLD = 32  # item 6's: a subnet with more hosts shows the seen ones and one line for the rest
_HISTORY = "cn: monitor: history: {}"
_NO_ROUND = "No round finished."
_MODES = ("list", "show", "follow", "rerun", "delete", "clear", "runs", "delete_run")
_NOTHING_DELETED = "cn: monitor: nothing was deleted"
_NOTHING_RECORDED = "cn: monitor: nothing is recorded; nothing was deleted"
_KEEPS_SPACE = "the deleted rounds keep their space until the next --delete or --clear"
_NO_USABLE_TARGET = "no usable target; see cn monitor --help"
_CLEAR_QUESTION = "Delete all of it? This cannot be undone. [y/N] "


def usage_problem(args: argparse.Namespace) -> Optional[str]:
    """
    What is wrong with a ``cn monitor`` command line, or None: the modes (targets, ``--list``, ``--show``,
    ``--follow``, ``--rerun``, ``--delete``, ``--clear``) exclude each other, ``--every``/``--for``/``--tcp`` go with
    targets only (``--rerun`` takes ``--every`` and ``--for`` too: they change the plan it reuses), ``--since`` not
    with ``--list``, ``--delete`` or ``--clear``, ``--yes`` goes with ``--delete`` or ``--clear``, an ID has 4 or more
    hex digits, and the interval and the duration are at least ``MIN_INTERVAL``. ``--available`` goes with targets or
    ``--show`` only (``--rerun`` runs rounds, and is refused too), and never with ``--since``: never seen means the
    whole history. ``main`` refuses with it before anything starts (and before stdin is read).
    """
    modes = [name for name in _MODES if getattr(args, name, None) not in (None, False)]  # even ''
    since = getattr(args, "since", None)
    if len(modes) > 1:
        return " and ".join("--" + mode.replace("_", "-") for mode in modes) + " cannot be combined"
    names = getattr(args, "names", False)
    if names and modes and modes[0] != "rerun":
        return "--names goes with targets or --rerun"
    if not names and getattr(args, "view", None) is not None:
        return "--view and --all-views go with --names"
    available = getattr(args, "available", False)
    if available and modes and modes[0] != "show":
        return f"--available goes with targets or --show, not with --{modes[0].replace('_', '-')}"
    if available and since is not None:
        return "--available does not go with --since: never seen means the whole history"
    if getattr(args, "yes", False) and not {"delete", "clear", "delete_run"} & set(modes):
        return "--yes goes with --delete, --delete-run or --clear"
    if modes:
        mode = modes[0]
        flag_mode = mode.replace("_", "-")
        if getattr(args, "objects", None) or getattr(args, "file", None) is not None:
            return f"--{flag_mode} takes no targets"
        for name, flag in (("tcp", "--tcp"), ("every", "--every"), ("run_for", "--for")):
            if mode == "rerun" and name != "tcp":
                continue  # a rerun's --every and --for override the plan it reuses
            if getattr(args, name, None) is not None:
                return f"{flag} goes with targets, not with --{flag_mode}"
        if mode in ("list", "delete", "clear", "runs", "delete_run") and since is not None:
            return f"--since does not go with --{flag_mode}"
        if mode in ("show", "follow", "rerun", "delete", "runs"):
            problem = id_problem(getattr(args, mode))
            if problem:
                return problem
    run_id = getattr(args, "delete_run", None)
    if run_id is not None and not ph._history_run_id(run_id):
        return "--delete-run needs a full run ID from --runs"
    every, run_for = getattr(args, "every", None), getattr(args, "run_for", None)
    if every is not None and every.total_seconds() < MIN_INTERVAL:
        return f"--every must be at least {int(MIN_INTERVAL)}s"
    if run_for is not None and run_for.total_seconds() < MIN_INTERVAL:  # as the menu's question: 0s is no run
        return f"--for must be at least {int(MIN_INTERVAL)}s"
    if every is not None and run_for is not None and run_for < every:
        return "--for must be at least as long as --every"
    return None


def _when(stamp: Optional[float]) -> str:
    """A time as ``format_time`` prints it (``cn diff``'s form), or "" for none."""
    return "" if stamp is None else format_time(datetime.fromtimestamp(stamp, tz=timezone.utc))


def _day(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%d")


def _clock(stamp: float, now: Optional[float] = None) -> str:
    """``09:14:00`` (UTC), with the date in front when ``now`` is given and falls on another day."""
    moment = datetime.fromtimestamp(stamp, tz=timezone.utc)
    if now is not None and _day(stamp) != _day(now):
        return moment.strftime("%Y-%m-%d %H:%M:%S")
    return moment.strftime("%H:%M:%S")


def _span(seconds: float) -> str:
    """``30s``, ``5m``, ``2h``, ``1d``: an interval as it was typed, when it is a whole number of a unit."""
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{int(seconds // size)}{unit}"
    return f"{int(seconds)}s"


def _slots(started: float, interval: float, until: float) -> int:
    """How many slots ``started + n x interval`` fall before ``until``: the "up to" of ``round 14 of up to 120``."""
    return math.ceil((until - started) / interval)


def _tcp_open(rows: Iterable[ResultRow]) -> bool:
    """A stored row with a port that was open."""
    return any(state == "open" for row in rows for state in (row.tcp or {}).values())


def _say(message: str) -> None:
    """One line on the console (stderr in command-line mode), as it is: no markup, no wrap."""
    console.print(message, markup=False, soft_wrap=True)


def _since(since: Any) -> Optional[float]:
    """``--since`` as a time (an age counts back from now), or None for every round kept."""
    if since is None:
        return None
    when = since_time(since, datetime.fromtimestamp(time.time(), tz=timezone.utc))
    return when.timestamp() if when is not None else None


# --- the request and what a run leaves -----------------------------------------------------------------

@dataclass(frozen=True)
class Request:
    """What is pinged: the canonical tokens, the ports, the host list (all three in the key) and the expanded
    targets the grid's blocks come from."""

    tokens: List[str]
    ports: Tuple[int, ...]
    hosts: List[str]
    inputs: List[UserInput]
    key: str

    @property
    def short_id(self) -> str:
        return ph.short_id(self.key)

    def index(self) -> Dict[str, int]:
        return {host: number for number, host in enumerate(self.hosts)}

    def blocks(self) -> List[ping_grid.Block]:
        subnets = [text for kind, text, _ in self.inputs if kind == "subnet"]
        singles = [host for kind, _, hosts in self.inputs if kind != "subnet" for host in hosts]
        return ping_grid.build_blocks(subnets, singles, self.index())


@dataclass
class RunPlan:
    """How a run goes: ``every`` seconds between round starts (None: one round), no round starts at or after
    ``until`` (None: until stopped), the summary takes the earlier rounds from ``since`` on (None: every one kept).
    ``source`` is the ``--file`` name the list shows."""

    every: Optional[float] = None
    until: Optional[float] = None
    since: Optional[float] = None
    source: Optional[str] = None
    icmp: bool = True
    require_history: bool = False  # a rerun depends on the history it read


@dataclass
class RunOutcome:
    """What a run, or a read of the store, leaves for the summary."""

    request: Request
    tracker: ph.Tracker
    rounds: int = 0  # this run's (a read: every one read)
    earlier: int = 0  # read from the store before this run's first
    late: int = 0  # slots skipped by a round that overran
    first: Optional[float] = None  # the start of this run's first round
    interval: Optional[float] = None
    last_rows: List[Row] = field(default_factory=list)
    last_id: int = 0  # every stored round up to this id is read (PingStore.last_round_id when the read began)
    unresolved: Set[str] = field(default_factory=set)  # names a round could not resolve
    resolved: Set[str] = field(default_factory=set)  # names a round resolved: never in not_found
    probe_failed: bool = False
    tcp_open: bool = False
    store_error: Optional[str] = None
    stop_reason: Optional[str] = None
    running: bool = False
    live_runs: FrozenSet[str] = frozenset()  # a read: the runs of the request going on
    last_run: Optional[str] = None  # a read: the run of the last round folded in

    def online_now(self) -> bool:
        """Whether a period the last round saw goes on now: the run that recorded that round is still going on. Another
        run going on never saw the host (it may not have recorded a round yet), so the period ended there."""
        return self.last_run is not None and self.last_run in self.live_runs


class MonitorObserver(Protocol):
    """Callbacks run synchronously on the run thread; consumers copy values they retain.

    An observer may also have ``on_wait(until)``: a run that waits for its next round calls it, before the
    ``waiting`` status, with the time that round is due (seconds since the epoch, on the wall clock)."""

    def on_started(self, run_id: str) -> None: ...
    def on_status(self, stage: str, completed: int, total: int) -> None: ...
    def on_round(self, run_id: str, revision: int, outcome: RunOutcome) -> None: ...


def _stored_round(stored: StoredRound) -> ph.Round:
    rows = {
        row.host: {"Host": row.host, "Address": row.address, "Result": row.result,
                   **{f"TCP {port}": state for port, state in (row.tcp or {}).items()}}
        for row in stored.rows
    }
    return ph.Round(stored.started, stored.interval, stored.observations, rows, {row.host: row.t for row in stored.rows})


def _stored_rounds(store: PingStore, request_id: int, *, since: Optional[float], before: Optional[float] = None,
                   newer_than: int = 0, through: Optional[int] = None) -> Iterator[StoredRound]:
    """The request's stored rounds with an id above ``newer_than`` and up to ``through``, in start order, a page at
    a time (each page one short read)."""
    after: Optional[Tuple[float, int]] = None
    while True:
        page = store.rounds(request_id, since=since, before=before, after=after, newer_than=newer_than,
                            through=through)
        if not page:
            return
        yield from page
        after = (page[-1].started, page[-1].id)


def _latest(request: Request, observations: str, rows: Mapping[str, Row]) -> List[Row]:
    """The ``latest`` section: every host of the request in host order, its row when the round has one, else its
    character read back as a result, with no address (plan section 2.2). A run's own and a later --show agree."""
    latest: List[Row] = []
    for host, char in zip(request.hosts, observations):
        row = rows.get(host)
        if row is None:
            row = {"Host": host, "Address": "", "Result": ph.result_text(char)}
            row.update({f"TCP {port}": "" for port in request.ports})
        latest.append(row)
    return latest


def _latest_from(request: Request, stored: StoredRound) -> List[Row]:
    """The ``latest`` section from a stored round (``_latest``): only a seen host has a stored row."""
    rows: Dict[str, Row] = {}
    for found in stored.rows:
        row: Row = {"Host": found.host, "Address": found.address, "Result": found.result}
        row.update({f"TCP {port}": (found.tcp or {}).get(port, "") for port in request.ports})
        rows[found.host] = row
    return _latest(request, stored.observations, rows)


def _targets_label(info: RequestInfo, width: int = 44) -> str:
    """``sites.txt: 10.1.2.0/24, web01.example.net +10``: the newest run's file, then the targets cut to one line."""
    source = info.newest_run.source if info.newest_run is not None else None
    shown: List[str] = []
    for token in info.targets:
        if shown and len(", ".join(shown + [token])) > width:
            break
        shown.append(token)
    label = ", ".join(shown) + (f" +{len(info.targets) - len(shown)}" if len(shown) < len(info.targets) else "")
    return f"{source}: {label}" if source else label


def state_text(state: str, detail: str) -> str:
    """The list's ``State`` column: ``running: round 14 of up to 120, next at 09:15:00``, ``lost at 09:14:00``,
    ``stopped early``, ``finished``, ``failed``. JSON keeps the word and the detail apart."""
    if state == "stopped":
        return "stopped early"
    if state == "running" and detail:
        return f"running: {detail}"
    return f"{state} {detail}".strip()


def _title(info: RequestInfo) -> str:
    """``a3f9c2e1 · sites.txt: 10.1.2.0/24, web01.example.net +10 · TCP 22,443``: a request's line over its summary and
    over the question that deletes it."""
    title = f"{ph.short_id(info.key)} · {_targets_label(info)}"
    if info.tcp_ports:
        title += f" · TCP {','.join(str(port) for port in info.tcp_ports)}"
    return title


def _holds(runs: int, rounds: int, first: Optional[float], last: Optional[float]) -> str:
    """``3 runs, 412 rounds from 2026-10-08T22:00:00+00:00 to 2026-10-09T09:14:00+00:00``; no span without a round."""
    text = f"{_count(runs, 'run')}, {_rounds(rounds)}"
    return f"{text} from {_when(first)} to {_when(last)}" if rounds else text


def _clearing(path: Path, infos: Sequence[RequestInfo]) -> str:
    """The line before the question of ``--clear`` and of the menu's ``c``: what the history holds."""
    firsts = [info.first_round for info in infos if info.first_round is not None]
    lasts = [info.last_round for info in infos if info.last_round is not None]
    holds = _holds(sum(info.runs for info in infos), sum(info.rounds for info in infos),
                   min(firsts, default=None), max(lasts, default=None))
    return f"The ping history {path} holds {_count(len(infos), 'request')}: {holds}."


def _asking(path: Path, infos: Sequence[RequestInfo], *, whole: bool) -> Tuple[List[str], str]:
    """What a delete shows before it asks: the lines that say what is about to go, and the question (``--delete`` takes
    one request, ``--clear`` and the menu's ``c`` all of them)."""
    if whole:
        return [_clearing(path, infos)], _CLEAR_QUESTION
    [info] = infos
    lines = [_title(info), _holds(info.runs, info.rounds, info.first_round, info.last_round)]
    return lines, f"Delete it from {path}? This cannot be undone. [y/N] "


def _tcp_column(info: RequestInfo) -> str:
    """The ``TCP`` column of a request: its ports, or ``-``."""
    return ",".join(str(port) for port in info.tcp_ports) or "-"


def _confirmed(ctx: ScriptContext, question: str) -> bool:
    """Ask ``question`` (it ends in ``[y/N]``): ``y`` or ``yes``, in any case, is a yes. Anything else is a no: Enter,
    another answer, and the end of input (Ctrl+D; Ctrl+Z Enter on Windows). It never asks again."""
    # read_user_input reads with markup: unescaped, Rich would take "[y/N]" (and a "[" in a path) for a tag.
    return read_user_input(ctx, escape(question)).strip().lower() in ("y", "yes")


def _capital(text: str) -> str:
    return text[:1].upper() + text[1:]


def _started_on(run: RunInfo, now: float) -> str:
    """``since 09:00:00 on host01, pid 4242``: where a run that is going on started."""
    return f"since {_clock(run.started, now)} on {run.host}, pid {run.pid}"


def _going_as_text(info: RequestInfo, request: Request, run: RunInfo, now: float) -> str:
    """Why a rerun of ``info`` is refused when this cn expands its targets to another host list: the run would record
    under ``request``, which has ``run`` going on (the command line and the menu add their own ending)."""
    return (f"this cn expands {ph.short_id(info.key)}'s targets to another host list, recorded as {request.short_id}; "
            f"a run of {request.short_id} is going on ({_started_on(run, now)})")


def _admission_text(request: Request, run: RunInfo, now: float, rerun_info: Optional[RequestInfo]) -> str:
    """Explain the live owner, including a rerun whose expansion changed its request."""
    if rerun_info is not None and rerun_info.key != request.key:
        return _going_as_text(rerun_info, request, run, now)
    return f"a run of {request.short_id} is going on ({_started_on(run, now)})"


def _no_run(available: bool = False) -> Dict[str, List[Row]]:
    """The sections of a run that started nothing: what a refusal prints. With ``--available`` the empty ``unseen``
    section comes last, so a script finds the key whatever happened."""
    sections: Dict[str, List[Row]] = {"seen": [], "latest": [], "summary": [], "not_found": []}
    if available:
        sections["unseen"] = []
    return sections


# --- running a recorded request again -------------------------------------------------------------------------

def _plan_text(every: Optional[float], length: Optional[float]) -> str:
    """``every 1m for 2h``, ``every 30s until stopped`` or ``one round``."""
    if every is None:
        return "one round"
    return f"every {_span(every)} " + ("until stopped" if length is None else f"for {_span(length)}")


def _planned_length(run: RunInfo) -> Optional[float]:
    """The length a run was planned for: ``until`` less ``started`` in whole seconds (``until`` is ``time() + --for``
    taken a few ms before ``started``, and a typed length is whole seconds), None for a run until stopped or one round.
    Not the time the run lasted: one stopped by ``q`` after ten minutes still reruns for its two hours."""
    return None if run.until is None else float(round(run.until - run.started))


@dataclass(frozen=True)
class Rerun:
    """What ``--rerun`` and the menu's ``r`` start: ``template``, the run whose plan is reused (None: the request has
    no run), and the plan, a round every ``every`` seconds (None: one round) for ``length`` seconds (None: until
    stopped). ``changed``: ``--every`` or ``--for`` made it another plan than the template's."""

    template: Optional[RunInfo]
    every: Optional[float]
    length: Optional[float]
    changed: bool = False

    def text(self) -> str:
        """The plan as it is run, ``every 1m for 2h``."""
        return _plan_text(self.every, self.length)

    def template_text(self) -> str:
        """The plan of the template run, as it was recorded."""
        if self.template is None:
            return _plan_text(None, None)
        return _plan_text(self.template.interval, _planned_length(self.template))


def _rerun(short_id: str, runs: Sequence[RunInfo], *, every: Optional[float] = None, run_for: Optional[float] = None,
           now: Optional[float] = None) -> Tuple[Rerun, Optional[str]]:
    """
    The plan of a request's rerun from its ``runs`` (newest first, ``PingStore.runs``), and the problem with it, if any.
    The template is the newest run that pinged round after round, else the newest run (a request that cron feeds one
    round at a time reruns the two-hour watch someone made, not one round). ``every`` and ``run_for`` (seconds) change
    its interval or its length, each alone (plan section 3): a template of one round (or none) takes ``run_for`` alone
    as a run does, every minute, and ``every`` alone until stopped. Pure, but for ``now`` (the clock the template's
    start is shown against, default ``time.time()``): the command line and the menu share it.
    """
    template = next((run for run in runs if run.interval is not None), runs[0] if runs else None)
    base_every = template.interval if template is not None else None
    base_length = _planned_length(template) if template is not None else None
    plan_every = base_every if every is None else every
    plan_length = base_length if run_for is None else run_for
    if base_every is None and every is None and run_for is not None:
        plan_every = DEFAULT_INTERVAL  # as a run: --for alone is a round every minute
    rerun = Rerun(template, plan_every, plan_length, (plan_every, plan_length) != (base_every, base_length))
    problem = None
    if template is not None and base_every is not None and (every is None) != (run_for is None):
        started = f"{_clock(template.started, time.time() if now is None else now)} UTC"
        if run_for is not None and run_for < base_every:
            problem = (f"--for {_span(run_for)} is shorter than the {_span(base_every)} interval of {short_id}'s run "
                       f"started {started}; add --every")
        elif every is not None and base_length is not None and every > base_length:
            problem = (f"--every {_span(every)} is longer than the {_span(base_length)} length of {short_id}'s run "
                       f"started {started}; add --for")
    return rerun, problem


class PingMonitorModule(bulk_ping.BulkPingModule):
    """
    Menu item m and ``cn monitor``: a bulk ping over a period, recorded round by round, with a live grid, and the
    recorded requests listed, shown or followed without pinging (plan section 2).
    """
    cli_name = "monitor"

    @property
    def menu_key(self) -> str:
        return "m"

    @property
    def menu_title(self) -> str:
        return "Ping Monitor"

    # --- reading ICMP errors (plan section 4.5) -------------------------------------------------------
    def _classify_ping_result(self, returncode: Optional[int], output: str, *, ipv6: bool = False) -> str:
        """``cn ping``'s reading, and for a ``NO RESPONSE`` the ICMP error the output holds: ``REJECTED`` (the target
        itself sent it) or ``UNREACHABLE`` (anyone else did). ``_classify_stopped_ping`` comes through here too."""
        result = super()._classify_ping_result(returncode, output, ipv6=ipv6)
        if result == "NO RESPONSE":
            return ph.icmp_error_result(output) or result
        return result

    def _look_up(self, names: List[str]) -> List[Optional[str]]:
        """``cn ping``'s lookups, a batch of names at a time, each on a daemon thread (``_Background``): a name that
        waits on the resolver never holds the process open after a stop, as a pool's worker would."""
        answers: List[Optional[str]] = []
        for start in range(0, len(names), bulk_ping.BATCH_SIZE):
            lookups = [_Background(bulk_ping._lookup_address, name) for name in names[start:start + bulk_ping.BATCH_SIZE]]
            answers += [lookup.result() for lookup in lookups]
        return answers

    # --- the request -----------------------------------------------------------------------------------
    def _request(self, lines: Iterable[str], ports: Sequence[int], reject: Callable[[str, str], None]) -> Optional[Request]:
        """The request of the typed lines: their canonical tokens expanded again, so that every spelling of the same
        targets is one host list and one key (plan section 3.2). None when no line is usable."""
        tokens, _ = self._tokens(lines, reject, bulk_ping.MAX_TCP_HOSTS if ports else None)
        return self._request_of(tokens, ports) if tokens else None

    def _tokens(
        self, lines: Iterable[str], reject: Callable[[str, str], None], host_limit: Optional[int] = None
    ) -> Tuple[List[str], int]:
        """The canonical tokens of every usable line and the number of hosts they name. A line whose hosts an earlier
        line already named is a target too, so the order of the lines never changes the request."""
        typed: List[str] = []
        refused: Set[str] = set()

        def kept() -> Iterator[str]:
            for text in lines:
                typed.append(text)
                yield text

        def refuse(text: str, reason: str) -> None:
            refused.add(text)
            reject(text, reason)

        _, hosts = self._expand_targets(kept(), refuse, host_limit)
        usable: List[UserInput] = []
        for text in typed:
            kind, line_hosts, reason = self._parse_target(text)
            if text not in refused and reason is None and line_hosts:
                usable.append((kind, text, line_hosts))
        return ph.canonical_tokens(usable), len(hosts)

    def _request_of(self, tokens: Sequence[str], ports: Sequence[int], stored: Optional[RequestInfo] = None) -> Request:
        """A request from canonical tokens; a ``stored`` request keeps its own host list and key."""
        inputs, expanded = self._expand_targets(tokens, lambda target, reason: None)
        ordered = tuple(sorted(set(ports)))
        if stored is not None:
            return Request(list(tokens), ordered, list(stored.hosts), inputs, stored.key)
        return Request(list(tokens), ordered, expanded, inputs, ph.request_key(tokens, ordered, expanded))

    # --- the store -----------------------------------------------------------------------------------
    def _history_path(self, ctx: ScriptContext) -> Path:
        configured = ctx.cfg.get("ping_history_file")
        # "history_file =" left empty is the default: the path type reads an empty value as "." (the working directory).
        return Path(configured if configured and str(configured) != "." else "~/.cn-ping-history.db").expanduser()

    def _open_store(
        self, ctx: ScriptContext, *, write: bool, create: bool = True
    ) -> Tuple[Optional[PingStore], Optional[str]]:
        """The store, or None with the reason. A reader of a missing file gets (None, None): nothing recorded; so does a
        writer that passed ``create=False`` (the delete paths never make a history)."""
        try:
            return PingStore.open(self._history_path(ctx), write=write, create=create), None
        except StoreError as error:
            return None, str(error)

    def _state(self, run: RunInfo, now: Optional[float] = None) -> Tuple[str, str]:
        """A run's state word and its detail: ``running`` with ``round 14 of up to 120, next at 09:15:00``, ``lost``
        with ``at 09:14:00``, or ``finished``, ``stopped``, ``failed`` with none (plan section 2.3)."""
        now = time.time() if now is None else now
        state = ph.run_state(
            run.status, heartbeat=run.heartbeat, interval=run.interval, host=run.host, pid=run.pid, now=now,
            this_host=socket.gethostname(), pid_alive=oscompat.pid_exists,
        )
        if state == "lost":
            return state, f"at {_clock(run.heartbeat, now)}"
        if state != "running":
            return state, ""
        if run.interval is None:
            return state, "one round, in progress"
        detail = f"round {run.rounds}"
        detail += f" of up to {_slots(run.started, run.interval, run.until)}" if run.until is not None else " until stopped"
        upcoming = run.started + math.ceil((now - run.started) / run.interval) * run.interval
        if run.until is None or upcoming < run.until:
            detail += f", next at {_clock(upcoming, now)}"
        return state, detail

    def _live(self, info: RequestInfo, now: Optional[float] = None) -> Optional[RunInfo]:
        """The newest run of the request that is going on, if any (a lost one is not)."""
        return next((run for run in info.running if self._state(run, now)[0] == "running"), None)

    def _live_runs(self, info: Optional[RequestInfo]) -> FrozenSet[str]:
        """The ids of the request's runs that are going on (``RunOutcome.live_runs``)."""
        return frozenset(run.id for run in (info.running if info else ()) if self._state(run)[0] == "running")

    def _going_on(self, run: RunInfo) -> bool:
        """Whether a run whose row says ``running`` is going on: live, not lost (``PingStore.delete`` asks this)."""
        return self._state(run)[0] == "running"

    def _deletion_going_on(self, run: RunInfo) -> bool:
        """Allow deletion only for well-formed, finished runs or a confirmed dead local process."""
        if run.status == "running":
            if run.ended is not None or run.host != socket.gethostname():
                return True
            return not oscompat.pid_definitely_dead(run.pid)
        if run.status not in ("finished", "stopped", "failed"):
            return True
        ended = run.ended
        return not (type(ended) is int and -(2**63) <= ended <= 2**63 - 1 or
                    type(ended) is float and math.isfinite(ended))

    def _going(self, infos: Sequence[RequestInfo]) -> List[RunInfo]:
        """The runs of these requests that are going on, each request's newest first."""
        return [run for info in infos for run in info.running if self._going_on(run)]

    def _deletion_going(self, infos: Sequence[RequestInfo]) -> List[RunInfo]:
        """Runs protected from deletion, including local processes with a stale heartbeat."""
        return [run for info in infos for run in info.running if self._deletion_going_on(run)]

    def _deletion_text(self, infos: Sequence[RequestInfo], runs: Sequence[RunInfo]) -> str:
        """Explain conservative refusals without presenting uncertain owners as definitely alive."""
        known_live = {run.id for run in self._going(infos)}
        if any(run.id not in known_live for run in runs):
            return "a run is active or its state cannot be verified; nothing was deleted"
        return self._going_text(infos, runs)

    def _going_text(self, infos: Sequence[RequestInfo], runs: Sequence[RunInfo]) -> str:
        """Why nothing is deleted: ``a run of a3f9c2e1 is going on (since 09:00:00 on host01, pid 4242); stop it or let
        it end first; nothing was deleted``. Several runs are counted, and named with their requests when the requests
        differ."""
        now = time.time()
        ids = {info.id: ph.short_id(info.key) for info in infos}
        requests = list(dict.fromkeys(ids[run.request_id] for run in runs))

        def where(run: RunInfo) -> str:
            return _started_on(run, now)

        if len(runs) == 1:
            subject, verb, ending, detail = f"a run of {requests[0]}", "is", "stop it or let it end first", where(runs[0])
        else:
            subject = f"{len(runs)} runs of {requests[0]}" if len(requests) == 1 else f"{len(runs)} runs"
            verb, ending = "are", "stop them or let them end first"
            detail = "; ".join(where(run) if len(requests) == 1 else f"{ids[run.request_id]} {where(run)}" for run in runs)
        return f"{subject} {verb} going on ({detail}); {ending}; nothing was deleted"

    # --- the command line ----------------------------------------------------------------------------
    def run_cli(self, ctx: ScriptContext, args: argparse.Namespace) -> CliResult:
        """
        ``cn monitor``: a run (targets), ``--list``, ``--show ID``, ``--follow ID``, ``--delete ID``, ``--clear`` or
        ``--rerun ID``; the sections and exit status of each are in plan section 2.2 (``--delete`` and ``--clear``:
        the history-management plan, section 5; ``--rerun``: a run's, the rerun plan, section 4). ``main`` has
        refused every mix of modes before (``usage_problem``).
        """
        ctx.logger.info("Request Type - Ping Monitor (command line)")
        if args.list:
            return self._cli_list(ctx, args.format)
        if getattr(args, "runs", None) is not None:
            return self._cli_runs(ctx, args.runs)
        if getattr(args, "delete_run", None) is not None:
            return self._cli_delete_run(ctx, args.delete_run, args.yes)
        if args.delete or args.clear:
            return self._cli_delete(ctx, args)
        if args.rerun:
            return self._cli_rerun(ctx, args)
        if args.show or args.follow:
            return self._cli_show(ctx, args)
        return self._cli_run(ctx, args)

    def _cli_run(self, ctx: ScriptContext, args: argparse.Namespace) -> CliResult:
        empty = _no_run(getattr(args, "available", False))
        try:
            objects = read_objects(args.objects, args.file)
        except (OSError, UnicodeDecodeError) as exc:  # a file that is missing, a directory or not UTF-8
            source = "standard input" if args.file in (None, "-") else args.file
            _say(f"cn: monitor: cannot read {source}: {getattr(exc, 'strerror', None) or exc}")
            return CliResult(2, empty)
        if not objects:
            _say("cn: monitor: no targets given; see cn monitor --help")
            return CliResult(2, empty)
        source_file = getattr(args, "source_file", None)
        return self._cli_track(
            ctx, args, objects, tuple(args.tcp or ()),
            every=args.every.total_seconds() if args.every else (DEFAULT_INTERVAL if args.run_for else None),
            length=args.run_for.total_seconds() if args.run_for else None,
            source=Path(source_file).name if source_file else None,
        )

    def _cli_track(
        self, ctx: ScriptContext, args: argparse.Namespace, lines: Iterable[str], ports: Tuple[int, ...], *,
        every: Optional[float], length: Optional[float], source: Optional[str],
        before: Optional[Callable[[Request], Optional[Tuple[int, str]]]] = None,
        rerun_info: Optional[RequestInfo] = None, template: Optional[RunInfo] = None,
    ) -> CliResult:
        """
        What a run does with the targets it has, typed (``_cli_run``) or recorded (``_cli_rerun``): the ICMP check, the
        request, the plan (a round every ``every`` seconds, none after ``length`` seconds from now), the run, its
        sections, the report and the exit status. ``before`` is told the request just before the run starts and may
        refuse it: an exit status and the line to say (nothing is started, the refused targets stay in ``not_found``).
        With ``--available`` the ``unseen`` section is read after the run, so that its own rounds are in it (``_unseen``).
        """
        available = getattr(args, "available", False)
        empty = _no_run(available)
        icmp = shutil.which("ping") is not None
        missing = bulk_ping._PING_MISSING.replace("cn: ping:", "cn: monitor:")
        if not icmp:
            if not ports:
                _say(missing)
                return CliResult(2, empty)
            _say(f"{missing}; ICMP skipped")

        not_found: List[Dict[str, str]] = []
        request = self._request(lines, ports, lambda target, reason: not_found.append({"object": target, "reason": reason}))
        if request is None:
            _say(f"cn: monitor: {_NO_USABLE_TARGET}")
            return CliResult(2, {**empty, "not_found": not_found})
        invalid = bool(not_found)

        refusal = before(request) if before is not None else None
        if refusal is not None:
            _say(refusal[1])
            return CliResult(refusal[0], {**empty, "not_found": not_found})
        names = None
        try:
            if getattr(args, "names", False):
                from cn_tool.utils.monitor_names import NamesError, prepare

                try:
                    names = prepare(self, ctx, request, getattr(args, "view", None), template=template,
                                    rerun=rerun_info is not None)
                except NamesError as error:
                    _say(f"cn: monitor: {error}; nothing was started")
                    return CliResult(error.code, {**empty, "not_found": not_found})
            plan = RunPlan(
                every=every,
                until=time.time() + length if length is not None else None,
                since=_since(args.since),
                source=source,
                icmp=icmp,
                require_history=rerun_info is not None,
            )
            outcome = (self._track(ctx, request, plan, observer=names) if names is not None
                       else self._track(ctx, request, plan))
        except AlreadyRunning as error:
            text = _admission_text(request, error.run, time.time(), rerun_info)
            _say(f"cn: monitor: {text}; --follow {request.short_id} shows it; nothing was started")
            return CliResult(2, {**empty, "not_found": not_found})
        except StoreError as error:
            _say(_HISTORY.format(error))
            return CliResult(3, {**empty, "not_found": not_found})
        if outcome.store_error:
            _say(_HISTORY.format(outcome.store_error))
        if not outcome.rounds:
            _say(_NO_ROUND)
        missed = outcome.unresolved - outcome.resolved  # names are resolved every round: one answer finds the host
        not_found.extend({"object": name, "reason": bulk_ping._NO_SUCH_HOST} for name in sorted(missed))

        data = {**self._sections(outcome, args.format), "not_found": not_found}
        history_failed = outcome.store_error is not None  # said above; the exit is 3 and ``unseen`` stays empty
        if available:
            data["unseen"] = []
            if not history_failed:
                data["unseen"], history_failed = self._read_unseen(ctx, request.key, args.format)
        if names is not None:
            names.add_columns(data, args.format)
            if names.warning:
                _say(names.warning)
        self._save_report_rows(ctx, self._seen_rows(outcome, "report"))
        found = bool(outcome.rounds) and (outcome.tcp_open if request.ports else bool(data["seen"]))
        failed = outcome.probe_failed or history_failed
        return CliResult(cli_exit_code(found, invalid, failed), data)

    def _cli_rerun(self, ctx: ScriptContext, args: argparse.Namespace) -> CliResult:
        """
        ``--rerun ID`` (rerun plan, section 4): a new run of a recorded request with its stored targets and ports and
        the plan of its template run (``_rerun``), ``--every`` and ``--for`` changing it. In order: read the history (a
        reader: it creates nothing); the request and its runs in one snapshot; a run of it going on; the plan against
        the template; then a run's own tail (``_cli_track``). Every refusal is one stderr line, a run's empty sections
        on stdout, and nothing started.
        """
        empty = _no_run()
        store, error = self._open_store(ctx, write=False)
        if error:
            _say(_HISTORY.format(error))
            return CliResult(3, empty)
        if store is None:
            _say(f"cn: monitor: no recorded request has the ID '{args.rerun}': nothing is recorded yet")
            return CliResult(2, empty)
        with store:
            try:
                info, problem, runs = self._request_and_runs(store, args.rerun)
            except StoreError as exc:
                _say(_HISTORY.format(exc))
                return CliResult(3, empty)
        if info is None:
            _say(f"cn: monitor: {problem}")
            return CliResult(2, empty)
        short = ph.short_id(info.key)
        now = time.time()
        going = self._live(info, now)
        if going is not None:
            _say(f"cn: monitor: a run of {short} is going on ({_started_on(going, now)}); --follow {short} shows it; "
                 "nothing was started")
            return CliResult(2, empty)
        rerun, problem = _rerun(
            short, runs, every=args.every.total_seconds() if args.every else None,
            run_for=args.run_for.total_seconds() if args.run_for else None, now=now,
        )
        if problem:
            _say(f"cn: monitor: {problem}")
            return CliResult(2, empty)
        # Without a terminal the line is not printed: cron mails any stderr, and the README promises warnings and errors.
        on_terminal = ping_live.LiveScreen(get_global_color_scheme(ctx.cfg)).enabled

        def announce(request: Request) -> Optional[Tuple[int, str]]:
            other, reason = self._going_as(ctx, info, request)
            if reason is not None:
                return 3, _HISTORY.format(reason)
            if other is not None:
                return 2, (f"cn: monitor: {_going_as_text(info, request, other, time.time())}; "
                           f"--follow {request.short_id} shows it; nothing was started")
            line, warning = self._rerun_notice(ctx, info, rerun, request, line=on_terminal)
            if line:
                _say(line)
            if warning:
                _say(f"cn: monitor: {warning}")
            return None

        return self._cli_track(
            ctx, args, info.targets, info.tcp_ports, every=rerun.every, length=rerun.length,
            source=info.newest_run.source if info.newest_run is not None else None,
            before=announce, rerun_info=info, template=rerun.template,
        )

    def _rerun_notice(
        self, ctx: ScriptContext, info: RequestInfo, rerun: Rerun, request: Request, *, line: bool
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        What a rerun says before it starts (rerun plan, section 5), for the command line and the menu: the log line
        (always), the line that names what is reused (``line``: only where it is wanted, else None) and the warning
        that this cn expands the stored targets to another host list, so that the run records a new request (None when
        it is the same one).
        """
        short, template = ph.short_id(info.key), rerun.template
        if template is None:
            ctx.logger.info("Ping Monitor - rerun of %s: %s", short, rerun.text())
        else:
            ctx.logger.info("Ping Monitor - rerun of %s as run %s started %s: %s", short, template.id,
                            _when(template.started), rerun.text())
        warning = None
        if request.key != info.key:
            warning = (f"this cn expands {short}'s targets to another host list ({_count(len(request.hosts), 'host')}, "
                       f"recorded {len(info.hosts):,}); the run records a new request, {request.short_id}, without "
                       f"{short}'s rounds")
        if not line:
            return None, warning
        text = f"Re-running {_title(info)} · {rerun.text()}"
        if template is not None:
            started = f"{_clock(template.started, time.time())} UTC"
            text += (f"; its run started {started}: {rerun.template_text()}" if rerun.changed
                     else f", as its run started {started}")
        return text, warning

    def _going_as(
        self, ctx: ScriptContext, info: RequestInfo, request: Request
    ) -> Tuple[Optional[RunInfo], Optional[str]]:
        """
        The run going on of the request that a rerun of ``info`` records under, when that is not ``info`` itself: this
        cn expands the stored targets to another host list, hence another key, and that request (a first rerun made it)
        may have a run going on that the check of ``info``'s own runs cannot see. The request is looked up now, just
        before the run starts, by its key. Returns (run, None) when there is one, (None, reason) when the history
        cannot be read, else (None, None). Shared by ``--rerun`` and the menu's ``r``.
        """
        if request.key == info.key:
            return None, None  # the same request: the check of its own runs was made
        store, error = self._open_store(ctx, write=False)
        if error:
            return None, error
        if store is None:
            return None, None
        with store:
            try:
                other = store.request(request.key)
            except StoreError as exc:
                return None, str(exc)
        return (self._live(other) if other is not None else None), None

    def _cli_list(self, ctx: ScriptContext, fmt: str) -> CliResult:
        store, error = self._open_store(ctx, write=False)
        if error:
            _say(_HISTORY.format(error))
            return CliResult(3, {"requests": []})
        if store is None:
            return CliResult(1, {"requests": []})
        with store:
            try:
                infos = store.requests()
            except StoreError as exc:
                _say(_HISTORY.format(exc))
                return CliResult(3, {"requests": []})
        rows = [self._request_row(info, fmt) for info in infos]
        return CliResult(0 if rows else 1, {"requests": rows})

    def _request_row(self, info: RequestInfo, fmt: str, number: Optional[int] = None) -> Row:
        """One row of the list: ``State`` is the running run's, else the newest run's; JSON splits it into ``State``
        (one word) and ``Detail``. The ``#`` column is the menu's."""
        now = time.time()
        run = self._live(info, now) or info.newest_run
        state, detail = self._state(run, now) if run is not None else ("", "")
        row: Row = {} if number is None else {"#": number}
        row.update({
            "ID": ph.short_id(info.key),
            "Targets": _targets_label(info),
            "TCP": _tcp_column(info),
            "Runs": info.runs,
            "Rounds": info.rounds,
            "Last round": _when(info.last_round),
        })
        if fmt == "json":
            row.update({"State": state, "Detail": detail})
        else:
            row["State"] = state_text(state, detail)
        return row

    def _find(self, store: PingStore, prefix: str) -> Tuple[Optional[RequestInfo], Optional[str]]:
        """The one request whose ID starts with ``prefix``, or the reason there is none."""
        try:
            matches = store.find(prefix)
        except ValueError as exc:
            return None, str(exc)
        if not matches:
            return None, f"no recorded request has the ID '{prefix}'; see cn monitor --list"
        if len(matches) > 1:
            candidates = ", ".join(ph.short_id(info.key) for info in matches)
            return None, f"'{prefix}' is the start of {len(matches)} IDs ({candidates}); give more digits"
        return matches[0], None

    def _request_and_runs(
        self, store: PingStore, prefix: str
    ) -> Tuple[Optional[RequestInfo], Optional[str], List[RunInfo]]:
        """The request that ``prefix`` names (``_find``: its reason when none) and its runs, newest first, read in one
        snapshot, so the runs going on and the template of a rerun are of one moment. ``--rerun`` and the menu's ``r``
        both read the history this way when they start.

        @raise StoreError: the history cannot be read."""
        with store.snapshot():
            info, problem = self._find(store, prefix)
            return info, problem, store.runs(info.id) if info is not None else []

    def _cli_show(self, ctx: ScriptContext, args: argparse.Namespace) -> CliResult:
        available = getattr(args, "available", False)
        empty: Dict[str, List[Row]] = {"seen": [], "latest": [], "summary": []}
        if available:
            empty["unseen"] = []
        prefix = args.follow or args.show
        if args.follow and not ping_live.LiveScreen(get_global_color_scheme(ctx.cfg)).enabled:
            _say("cn: monitor: --follow needs a terminal on stderr; --show prints the summary")
            return CliResult(2, empty)
        store, error = self._open_store(ctx, write=False)
        if error:
            _say(_HISTORY.format(error))
            return CliResult(3, empty)
        if store is None:
            _say(f"cn: monitor: no recorded request has the ID '{prefix}': nothing is recorded yet")
            return CliResult(2, empty)
        with store:
            try:
                info, problem = self._find(store, prefix)
                if info is None:
                    _say(f"cn: monitor: {problem}")
                    return CliResult(2, empty)
                since = _since(args.since)
                outcome = self._read(store, info, since=since)
                if args.follow and outcome.running:
                    outcome = _Follow(self, ctx, store, info, outcome, since).go()
                elif args.follow:
                    _say(f"cn: monitor: no run of {ph.short_id(info.key)} is going on; showing its summary")
            except StoreError as exc:
                _say(_HISTORY.format(exc))
                return CliResult(3, empty)
            history_failed = False
            unseen: List[Row] = []
            if available:  # still in the open store; the summary is printed when the coverage cannot be read
                try:
                    unseen = self._unseen(store, info.key, args.format)
                except StoreError as exc:
                    _say(_HISTORY.format(exc))
                    history_failed = True
        data = self._sections(outcome, args.format)
        if available:
            data["unseen"] = unseen
        self._save_report_rows(ctx, self._seen_rows(outcome, "report"))
        found = outcome.tcp_open if outcome.request.ports else bool(data["seen"])
        return CliResult(3 if history_failed else 0 if found else 1, data)

    def _cli_runs(self, ctx: ScriptContext, prefix: str) -> CliResult:
        empty: Dict[str, List[Row]] = {"runs": []}
        store, error = self._open_store(ctx, write=False)
        if error:
            _say(_HISTORY.format(error))
            return CliResult(3, empty)
        if store is None:
            _say(f"cn: monitor: no recorded request has the ID '{prefix}': nothing is recorded yet")
            return CliResult(2, empty)
        try:
            with store:
                info, problem, runs = self._request_and_runs(store, prefix)
                if info is None:
                    _say(f"cn: monitor: {problem}")
                    return CliResult(2, empty)
                rows = []
                for run in runs:
                    state, _ = self._state(run)
                    if state == "lost" and self._deletion_going_on(run):
                        if run.host != socket.gethostname():
                            state = "stale heartbeat; remote owner unverified"
                        elif oscompat.pid_exists(run.pid):
                            state = "stale heartbeat; local process alive"
                        else:
                            state = "stale heartbeat; local process unverified"
                    rows.append({"Run ID": run.id, "Started": _when(run.started), "State": state,
                                 "Rounds": run.rounds, "Ended": _when(run.ended)})
            return CliResult(0 if rows else 1, {"runs": rows})
        except StoreError as exc:
            _say(_HISTORY.format(exc))
            return CliResult(3, empty)

    def _cli_delete_run(self, ctx: ScriptContext, run_id: str, yes: bool) -> CliResult:
        empty: Dict[str, List[Row]] = {"deleted": []}
        if not yes and not auth._can_prompt():
            _say("cn: monitor: --delete-run asks before deleting and there is no terminal to ask on; "
                 "add --yes to delete without asking")
            return CliResult(2, empty)
        store, error = self._open_store(ctx, write=True, create=False)
        if error:
            _say(_HISTORY.format(error))
            return CliResult(3, empty)
        if store is None:
            _say(f"cn: monitor: no recorded run has ID '{run_id}': nothing is recorded yet")
            return CliResult(2, empty)
        try:
            with store:
                run = store.run(run_id)
                if run is None:
                    _say(f"cn: monitor: no recorded run has ID '{run_id}'; see cn monitor --runs REQUEST_ID")
                    return CliResult(2, empty)
                if self._deletion_going_on(run):
                    _say("cn: monitor: this run is active or its state cannot be verified; nothing was deleted")
                    return CliResult(2, empty)
                if not yes:
                    brief = store.request_brief(run.request_id)
                    if brief is None:
                        _say("cn: monitor: this run is no longer in the ping history; nothing was deleted")
                        return CliResult(1, empty)
                    targets = ", ".join(brief["targets_preview"]) or "unavailable"
                    if brief["target_count"] is None or brief["target_count"] > len(brief["targets_preview"]):
                        targets += " …"
                    ports = ",".join(str(port) for port in brief["ports_preview"]) or "none"
                    if brief["port_count"] is None or brief["port_count"] > len(brief["ports_preview"]):
                        ports += " …"
                    _say(f"Request {ph.short_id(brief['key'])} · targets: {targets} · TCP {ports}")
                    _say(f"Run {run.id} · started {_when(run.started)} · {_rounds(run.rounds)}")
                if not yes and not _confirmed(ctx, f"Delete run {run.id} from {store.path}? This cannot be undone. [y/N] "):
                    _say(_NOTHING_DELETED)
                    return CliResult(1, empty)
                status = store.delete_run(run.id, run.request_id, going_on=self._deletion_going_on)
                if status == "running":
                    _say("cn: monitor: this run is active or its state cannot be verified; nothing was deleted")
                    return CliResult(2, empty)
                if status == "missing":
                    _say("cn: monitor: this run is no longer in the ping history; nothing was deleted")
                    return CliResult(1, empty)
                try:
                    store.sweep()
                except Exception:
                    ctx.logger.exception("Ping Monitor - run deleted, but history cleanup failed")
                    _say(_HISTORY.format(f"cleanup failed; {_KEEPS_SPACE}"))
            ctx.logger.info("Ping Monitor - deleted run %s from the ping history", run.id)
            return CliResult(0, {"deleted": [{"Run ID": run.id, "Started": _when(run.started), "Rounds": run.rounds}]})
        except StoreError as exc:
            _say(_HISTORY.format(exc))
            return CliResult(3, empty)

    # --- deleting from the history -------------------------------------------------------------------
    def _delete(
        self, store: PingStore, keys: Optional[Sequence[str]], *, whole: bool
    ) -> Tuple[Deletion, Optional[str]]:
        """
        Delete the requests ``keys`` (None: every one) and, unless a run of them is going on or there was nothing to
        delete, free their rounds (``whole``: and give the file's pages back). The command line and the menu share it.
        Returns the deletion and, when the sweep failed, its reason: the records are gone by then, so that is a warning.

        @raise StoreError: the delete failed, nothing was deleted.
        """
        deletion = store.delete(keys, going_on=self._deletion_going_on, guard_all=True)
        if not deletion.requests or deletion.going_on:
            return deletion, None
        try:
            store.sweep(vacuum=whole)
        except StoreError as error:
            return deletion, str(error)
        except Exception:
            return deletion, "cleanup failed"
        return deletion, None

    def _deleted_row(self, info: RequestInfo) -> Row:
        """One row of the ``deleted`` section: a request as ``--list`` shows it, with its first round too."""
        return {
            "ID": ph.short_id(info.key),
            "Targets": _targets_label(info),
            "TCP": _tcp_column(info),
            "Runs": info.runs,
            "Rounds": info.rounds,
            "First round": _when(info.first_round),
            "Last round": _when(info.last_round),
        }

    def _cli_delete(self, ctx: ScriptContext, args: argparse.Namespace) -> CliResult:
        """
        ``--delete ID`` and ``--clear`` (history-management plan, section 3). In order: no terminal to ask on and no
        ``--yes`` (before the history is opened); open it without creating it; the request; a run going on; the
        question; the delete. Every refusal is one stderr line and an empty ``deleted`` section.
        """
        whole = bool(args.clear)
        refused: Dict[str, List[Row]] = {"deleted": []}
        if not args.yes and not auth._can_prompt():
            _say(f"cn: monitor: {'--clear' if whole else '--delete'} asks before deleting and there is no terminal to "
                 "ask on; add --yes to delete without asking")
            return CliResult(2, refused)
        store, error = self._open_store(ctx, write=True, create=False)
        if error:
            _say(_HISTORY.format(error))
            return CliResult(3, refused)
        if store is None:
            if whole:
                _say(_NOTHING_RECORDED)
                return CliResult(1, refused)
            _say(f"cn: monitor: no recorded request has the ID '{args.delete}': nothing is recorded yet")
            return CliResult(2, refused)
        with store:
            try:
                return self._cli_delete_from(ctx, store, args)
            except StoreError as exc:
                _say(_HISTORY.format(exc))
                return CliResult(3, refused)

    def _cli_clear_leftovers(self, store: PingStore) -> CliResult:
        """``--clear`` of a history with no request: exit 1, nothing recorded, unless an interrupted delete left rounds that
        no run owns (and no reader sees). Those are freed, and the file gives its space back, as ``--clear`` does: exit
        0, the cleanup being what was asked for. Nothing anyone can see is deleted, so nothing is asked. A run that
        starts meanwhile is safe: its rounds have a run row, and a round without one is never anyone's."""
        refused: Dict[str, List[Row]] = {"deleted": []}
        freed = store.sweep(vacuum=True) if store.has_leftovers() else 0
        if not freed:  # none there, or another cn freed them first
            _say(_NOTHING_RECORDED)
            return CliResult(1, refused)
        _say(f"cn: monitor: freed {_count(freed, 'leftover round')} of an interrupted delete; the ping history is empty")
        return CliResult(0, refused)

    def _cli_delete_from(self, ctx: ScriptContext, store: PingStore, args: argparse.Namespace) -> CliResult:
        whole = bool(args.clear)
        refused: Dict[str, List[Row]] = {"deleted": []}
        if whole:
            infos = store.requests()
            if not infos:
                return self._cli_clear_leftovers(store)
        else:
            info, problem = self._find(store, args.delete)
            if info is None:
                _say(f"cn: monitor: {problem}")
                return CliResult(2, refused)
            infos = [info]
        going = self._deletion_going(infos)
        if going:
            _say(f"cn: monitor: {self._deletion_text(infos, going)}")
            return CliResult(2, refused)
        if not args.yes:
            lines, question = _asking(store.path, infos, whole=whole)
            for line in lines:
                _say(line)
            if not _confirmed(ctx, question):
                _say(_NOTHING_DELETED)
                return CliResult(1, refused)
        deletion, warning = self._delete(store, None if whole else [infos[0].key], whole=whole)
        if deletion.going_on:  # a run started while the question waited
            _say(f"cn: monitor: {self._deletion_text(deletion.requests, deletion.going_on)}")
            return CliResult(2, refused)
        if not deletion.requests:  # another cn deleted it meanwhile
            _say(_NOTHING_RECORDED if whole
                 else f"cn: monitor: {ph.short_id(infos[0].key)} is no longer in the ping history; nothing was deleted")
            return CliResult(1, refused)
        if warning:
            _say(_HISTORY.format(f"{warning}; {_KEEPS_SPACE}"))
        for gone in deletion.requests:
            ctx.logger.info("Ping Monitor - deleted %s from the ping history: %s, %s", ph.short_id(gone.key),
                            _count(gone.runs, "run"), _rounds(gone.rounds))
        return CliResult(0, {"deleted": [self._deleted_row(gone) for gone in deletion.requests]})

    # --- reading the store ---------------------------------------------------------------------------
    def _read(self, store: PingStore, info: RequestInfo, *, since: Optional[float],
              note: Optional[Callable[[ph.Change], None]] = None, note_after: int = 0) -> RunOutcome:
        """A recorded request's summary from the store alone: its rounds from ``since`` on (None: every one kept).
        ``note`` gets the changes of the rounds with an id above ``note_after`` (a follower's window read again)."""
        request = self._request_of(info.targets, info.tcp_ports, info)
        with store.snapshot():  # the state, the starts and the rounds of one history, whatever another run does
            current = store.request(info.key)
            # A request pruned and named again since it was found (by another run) has a new id: its rounds are there.
            request_id = current.id if current is not None else info.id
            through = store.last_round_id()
            starts = store.round_starts(request_id, since=since, through=through)
            spacing = ph.expected_spacing(start for start, interval in starts if interval is None)
            outcome = RunOutcome(request, ph.Tracker(request.hosts, request.ports, spacing))
            self._take_stored(outcome, store, request_id, since, through=through, note=note, note_after=note_after)
        outcome.live_runs = self._live_runs(current)
        outcome.running = bool(outcome.live_runs)
        return outcome

    def _unseen(self, store: PingStore, key: str, fmt: str) -> List[Row]:
        """
        The ``unseen`` section of ``--available``: the hosts of the request ``key`` that never replied in any round
        kept for it (``ping_coverage``), with the ``Unseen`` and ``Not tested`` rows as ``fmt`` spells them, read in one
        snapshot. A request it holds with no rounds lists every host as ``Not tested``, as the web table does. A subnet
        in which no host ever replied is named on stderr: this machine may not reach it. A request with no such host
        says so on stderr (an empty section does not print), never on stdout.

        @raise StoreError: the history cannot be read, a stored round does not fit the request, or the request is no
            longer in it (another cn deleted it since the caller found it: the section cannot be listed, and an empty
            one would not say so).
        """
        with store.snapshot():
            info = store.request(key)
            if info is None:
                raise StoreError(f"{ph.short_id(key)} is no longer in the ping history; its never-seen IPs cannot be listed")
            coverage = read_coverage(store, info)
        for network in coverage.silent_subnets:
            _say(f"cn: monitor: no IP in {network} ever replied; this machine may not be able to reach it")
        rows = unseen_rows(coverage, fmt, _when)
        if not rows:  # an empty section vanishes in table, md and csv: say that nothing is there, not that the option was ignored
            _say("cn: monitor: no never-seen IPs: every host of this target line replied at least once")
        return rows

    def _read_unseen(self, ctx: ScriptContext, key: str, fmt: str) -> Tuple[List[Row], bool]:
        """``_unseen`` for a run's tail, from a store opened for reading after the run: the rows, and whether the history
        could not be read (said on stderr, as every history failure is). No history file is nothing recorded."""
        store, error = self._open_store(ctx, write=False)
        if error:
            _say(_HISTORY.format(error))
            return [], True
        if store is None:
            return [], False
        with store:
            try:
                return self._unseen(store, key, fmt), False
            except StoreError as exc:
                _say(_HISTORY.format(exc))
                return [], True

    def _take_stored(self, outcome: RunOutcome, store: PingStore, request_id: int, since: Optional[float],
                     note: Optional[Callable[[ph.Change], None]] = None, through: Optional[int] = None,
                     note_after: int = 0) -> bool:
        """Fold the rounds committed after the last read into the outcome, in start order; ``note`` gets each change
        of a round with an id above ``note_after``.
        False when the caller must read the window again: one of them started before a round already folded in
        (another run of the request committed it late; the tracker takes rounds in time order only), or, after the
        first read, one is a one-round run's (it moves the median spacing the window was read with). The read holds
        to the rounds recorded when it began (``through``, else now): one committed during it, behind its cursor or
        not, waits for the next."""
        last: Optional[StoredRound] = None
        through = store.last_round_id() if through is None else through
        for stored in _stored_rounds(store, request_id, since=since, newer_than=outcome.last_id, through=through):
            if outcome.tracker.last_round is not None and stored.started < outcome.tracker.last_round:
                return False
            if stored.interval is None and outcome.last_id:
                return False
            for change in outcome.tracker.add(_stored_round(stored)):
                if note is not None and stored.id > note_after:
                    note(change)
            outcome.rounds += 1
            outcome.interval = stored.interval
            outcome.tcp_open = outcome.tcp_open or _tcp_open(stored.rows)
            last = stored
        outcome.last_id = max(outcome.last_id, through)
        if last is not None:
            outcome.last_rows = _latest_from(outcome.request, last)
            outcome.last_run = last.run_id
        return True

    # --- the menu ------------------------------------------------------------------------------------
    def run(self, ctx: ScriptContext) -> None:
        """Menu item m: the recorded requests when there are any, a summary of one, or a new run (plan 2.1, 2.3)."""
        ctx.logger.info("Request Type - Ping Monitor")
        _Menu(self, ctx).go()

    # --- a run ---------------------------------------------------------------------------------------
    def _track(self, ctx: ScriptContext, request: Request, plan: RunPlan, *,
               observer: Optional[MonitorObserver] = None) -> RunOutcome:
        """Run the plan: the earlier rounds first, then a round per slot until the end, ``q`` or a stop request, each
        recorded in the store and drawn in the live view (plan section 4.1). The menu and ``cn monitor`` share it."""
        return _Run(self, ctx, request, plan, observer=observer).go()

    def track_controlled(self, ctx: ScriptContext, request: Request, plan: RunPlan,
                         control: OperationControl, observer: MonitorObserver) -> RunOutcome:
        """Run without terminal access, cooperatively stopping through ``control``."""
        return _Run(self, ctx, request, plan, control=control, observer=observer).go()

    # --- output --------------------------------------------------------------------------------------
    def _sections(self, outcome: RunOutcome, fmt: str) -> Dict[str, List[Row]]:
        return {
            "seen": self._seen_rows(outcome, fmt),
            "latest": list(outcome.last_rows),
            "summary": [self._summary_row(outcome, fmt)] if outcome.tracker.rounds else [],
        }

    def _seen_rows(self, outcome: RunOutcome, fmt: str) -> List[Row]:
        """The ``seen`` section (plan section 3.5) in ``fmt``: JSON gets numbers and the periods as a list, the
        table at most ``TABLE_PERIODS`` periods, CSV, Markdown and the report every one as text."""
        tracker = outcome.tracker
        with_dates = tracker.first_round is not None and _day(tracker.first_round) != _day(tracker.last_round)
        rows: List[Row] = []
        online_now = outcome.online_now()
        for summary in tracker.summaries():
            row: Row = {"Host": summary.host, "Address": summary.address, "Latest": summary.latest}
            row.update({f"TCP {port}": summary.tcp.get(port, "") for port in outcome.request.ports})
            row.update({"First seen": _when(summary.first_seen), "Last seen": _when(summary.last_seen)})
            if fmt == "json":
                open_now = online_now and summary.ongoing
                row.update({
                    "Seen rounds": summary.seen_rounds,
                    "Rounds": summary.rounds,
                    "Online": [
                        {"from": _when(start), "to": None if open_now and number == len(summary.periods) else _when(end)}
                        for number, (start, end) in enumerate(summary.periods, 1)
                    ],
                })
            else:
                row["Seen"] = f"{summary.seen_rounds} of {summary.rounds} rounds"
                row["Online"] = ph.online_text(
                    summary.periods, ongoing=summary.ongoing, running=online_now, with_dates=with_dates,
                    limit=TABLE_PERIODS if fmt == "table" else None, dash="-" if fmt == "csv" else "–",
                )
            rows.append(row)
        return rows

    def _summary_row(self, outcome: RunOutcome, fmt: str) -> Row:
        tracker = outcome.tracker
        if fmt == "json":
            interval: Any = outcome.interval
        else:
            interval = _span(outcome.interval) if outcome.interval else "one round"
        return {
            "ID": outcome.request.short_id,
            "Started": _when(tracker.first_round),
            "Ended": _when(tracker.last_round),
            "Rounds": outcome.rounds,
            "Earlier rounds": outcome.earlier,
            "Interval": interval,
            "Hosts": len(outcome.request.hosts),
            "Seen": len(tracker.summaries()),
            "Answering": sum(1 for char in tracker.cells() if char in ph.SEEN),
        }

    def _display_rows(self, outcome: RunOutcome) -> List[Row]:
        """The menu's table: every host of a single target or a small subnet, seen or not; for a larger subnet the
        hosts seen and one line for the rest, as item 6 folds the silent ones (plan section 2.1)."""
        seen = {row["Host"]: row for row in self._seen_rows(outcome, "table")}
        cells, index, ports = outcome.tracker.cells(), outcome.request.index(), outcome.request.ports
        rows: List[Row] = []

        def add(hosts: List[str], fold: Optional[str]) -> None:
            if fold is None or len(hosts) <= DISPLAY_THRESHOLD:
                rows.extend(
                    seen[host] if host in seen else _blank_row(
                        host, ports, Latest=ph.result_text(cells[index[host]]), Seen=f"0 of {outcome.tracker.rounds} rounds"
                    )
                    for host in hosts
                )
                return
            found = [seen[host] for host in hosts if host in seen]
            rows.extend(found)
            if len(found) < len(hosts):
                if found:
                    label = f"(... and {len(hosts) - len(found):,} other hosts in {fold}: never answered)"
                else:
                    label = f"All {len(hosts):,} hosts in {fold}: never answered"
                rows.append(_blank_row(label, ports))

        listed: Set[str] = set()
        for kind, text, hosts in outcome.request.inputs:
            hosts = [host for host in hosts if host in index]
            listed.update(hosts)
            add(hosts, text if kind == "subnet" else None)
        # A stored request keeps the hosts it recorded (plan section 3.2), those today's expansion leaves out too.
        rest = [host for host in outcome.request.hosts if host not in listed]
        if rest:
            add(rest, "the recorded host list")
        return rows

    def _save_report_rows(self, ctx: ScriptContext, rows: List[Row]) -> None:
        """Queue the ``Ping Monitor`` sheet when ``report_auto_save`` is on: every seen host, every period."""
        if ctx.cfg.get("report_auto_save") and rows:
            columns = table_columns(rows)
            queue_save(ctx, columns, [[row.get(column, "") for column in columns] for row in rows],
                       sheet_name=SHEET, index=False, force_header=True)


# --- the frame ---------------------------------------------------------------------------------------------

_COUNT_WORDS = ping_grid.COUNT_WORDS


def frame(request: Request, blocks: Sequence[ping_grid.Block], tracker: ph.Tracker, pending: Dict[int, str], *,
          width: int, height: int, view: str, header: str, footer: str, rows: Optional[Mapping[str, Row]] = None,
          times: Optional[Mapping[str, float]] = None) -> List[ping_grid.Line]:
    """The live frame (plan section 2.4): the header, the counters, the grid (the compact view when it does not
    fit, the table after ``v``), the legend and the footer. ``rows`` and ``times``: the round in flight's rows and
    batch times so far, by host, laid over the last finished round as ``pending`` is. The legend explains the
    characters of the grid, or, under the table, the flags of its rows."""
    rows, times = rows or {}, times or {}
    answered_partly = {index for index, host in enumerate(request.hosts) if host in rows and ph.partial_reply(rows[host])}
    cells = tracker.cells(pending)
    counts = tracker.counts(pending)
    summaries = tracker.summaries()
    ever = {summary.index for summary in summaries}
    seen = len(ever) + sum(1 for index, char in pending.items() if char in ph.SEEN and index not in ever)
    numbers = [f"{counts[char]:,} {word}" for char, word in _COUNT_WORDS if counts.get(char)]
    numbers.append(f"{seen:,} seen of {len(request.hosts):,}")
    table = _table_rows(request, tracker, summaries, cells, pending, rows, times) if view == "table" else None
    spare = height - _FRAME_LINES - CHANGE_LINES  # the lines left for the body and the legend
    if table is None:
        legend = _legend_lines(ping_grid.legend(set(cells) - {ph.UNPROBED}), width)
    else:
        legend = _table_legend(table, bool(request.ports), width, spare)
    room = max(spare - len(legend), 1)
    if table is not None:
        body = _table_lines(table, room, width, request.ports)
    else:
        body = ping_grid.grid_lines(
            blocks, cells, width=width, height=room, changed=tracker.changed(pending),
            partial=tracker.partial(pending, answered_partly),
        ) or _crop(ping_grid.compact_lines(blocks, cells), room, width)
    return [
        [(_fit(header, width), "header")],
        [(_fit(" · ".join(numbers), width), "text")],
        [],
        *body,
        [],
        *legend,
        [(_fit(footer, width), "dim")],
    ]
