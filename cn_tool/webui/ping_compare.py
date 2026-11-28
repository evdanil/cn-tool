"""Ping's run comparison (R4-06): which hosts answer now that did not in the last run of the same request, and which
no longer do. Pure: no NiceGUI, no pipe, no clock of its own. No round-trip time is read or kept (D6).

The controller keeps a ``Runs`` (memory only); the page reads ``SessionController.ping_previous(job_id)`` and calls
``ping_diff``. Design: ``docs/plans/webui-r4-06-run-comparison.md``.
"""
from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import AbstractSet, Iterable, Mapping, Optional, Sequence

# An IPv6 zone in a target: ``%`` and the interface up to a space, comma, semicolon or bracket (kept as typed).
_ZONE = re.compile(r'(%[^\s,;\]]+)')

KEPT = 8  # requests whose last complete run is remembered; a run holds at most protocol.PING_ROWS_MAX host names
# The two groups the comparison adds to the Ping table (their keys are their labels, as for the outcome groups).
NOW, GONE = 'Now answering', 'No longer answering'
# What a selected one is called by the send buttons ("Monitor the 2 that no longer answer").
PHRASES = {NOW: 'that now answer', GONE: 'that no longer answer'}

_TCP_ANSWERS = {'open', 'closed'}  # connected, or refused or reset: something is there (bulk_ping._tcp_answered)
_TCP_SILENT = {'timeout', 'unreachable'}
_ICMP_SILENT = {'no response', 'no route'}


def fold(text: object) -> str:
    """``text`` stripped and case-folded, but an IPv6 zone (``%eth0`` of ``fe80::1%eth0``) kept as typed: an interface
    name is case-sensitive on Linux, so ``%ETH0`` and ``%eth0`` may be two probes. Host names and address digits fold."""
    return ''.join(part if part.startswith('%') else part.casefold()
                   for part in _ZONE.split(str(text).strip()))


def request_key(inputs: Iterable[object], tcp_ports: Iterable[object] = ()) -> str:
    """The request a run belongs to: its sorted targets and ports, as a digest (a Targets box may hold 0.9 MB).
    Order, repeats, surrounding spaces, empty lines and letter case do not make another request (so a host is
    known by its folded name too: ``host_name``)."""
    from hashlib import sha256
    from json import dumps
    lines = sorted({fold(line) for line in inputs} - {''})
    ports = sorted({int(port) for port in tcp_ports})
    return sha256(dumps([lines, ports], ensure_ascii=True).encode('ascii')).hexdigest()


def host_state(row: Mapping[str, object], icmp_available: bool = True) -> Optional[str]:
    """What one completed row says of its host: ``'answered'`` (ICMP OK, or a TCP port open or closed), ``'silent'``
    (every probe that was made got no answer) or None (a failed or missing probe: no evidence either way)."""
    status = str(row.get('Result') or '').strip().casefold()
    ports = [str(value or '').strip().casefold() for key, value in row.items() if str(key).startswith('TCP ')]
    if (icmp_available and (status == 'ok' or status.startswith('ok ('))) or any(value in _TCP_ANSWERS for value in ports):
        return 'answered'
    if icmp_available and status not in _ICMP_SILENT:
        return None
    if not all(value in _TCP_SILENT for value in ports) or not (icmp_available or ports):
        return None
    return 'silent'


def host_name(row: Mapping[str, object]) -> str:
    """The host a row is about, as the comparison knows it: its Target as ``fold`` reads it, as ``request_key`` reads
    the targets (Router1.example and router1.example are one request and one host; an IPv6 zone keeps its case)."""
    return fold(row.get('Host') or '')


def run_record(rows: Iterable[Mapping[str, object]], icmp_available: bool, at: float) -> dict:
    """What is kept of a complete run: when it ended, whether ICMP ran, and the names (``host_name``) of the hosts
    that answered and that were silent. A host on several rows answered when one of them did, and was silent only
    when all were."""
    answered, silent, unknown = set(), set(), set()
    for row in rows:
        host = host_name(row)
        if host:
            state = host_state(row, icmp_available)
            (answered if state == 'answered' else silent if state == 'silent' else unknown).add(host)
    return {'at': at, 'icmp': bool(icmp_available), 'answered': frozenset(answered),
            'silent': frozenset(silent - answered - unknown)}


@dataclass(frozen=True)
class Diff:
    """A run against the one before it: ``at`` is when that one ended (wall clock); ``now`` are the hosts that answer
    and were silent then, ``gone`` those that are silent and answered then."""
    at: float
    now: AbstractSet[str]
    gone: AbstractSet[str]

    def groups(self, row: Mapping[str, object]) -> tuple:
        """The comparison's groups a table row is in: ``(NOW,)``, ``(GONE,)`` or none."""
        host = host_name(row)
        return (NOW,) if host in self.now else (GONE,) if host in self.gone else ()


def ping_diff(previous: Optional[Mapping[str, object]], rows: Sequence[Mapping[str, object]],
              icmp_available: bool = True) -> Optional[Diff]:
    """``rows`` (a complete Ping result's) against ``previous`` (a ``run_record``), or None when there is nothing to
    compare: no earlier run, one run with ICMP and the other without (ping went missing or came back: a host that
    answered ICMP and now only times out on TCP did not go away), or no host with evidence in both runs. Only a host
    with evidence in both runs can have changed: an error, or a host one run does not hold, is no change."""
    if not previous or bool(previous.get('icmp', True)) != bool(icmp_available):
        return None
    current = run_record(rows, icmp_available, 0)
    if not (current['answered'] | current['silent']) & (previous['answered'] | previous['silent']):
        return None
    return Diff(previous['at'], current['answered'] & previous['silent'], current['silent'] & previous['answered'])


def sentence(diff: Optional[Diff], now: Optional[float] = None) -> str:
    """ "Since the last run (10:20 UTC): 3 now answer, 2 no longer answer." The time is UTC, with its date when the
    run was on another day than ``now``; empty without a comparison."""
    if diff is None:
        return ''
    import time
    from .texts import fmt_count, utc_stamp
    stamp, today = utc_stamp(diff.at), utc_stamp(time.time() if now is None else now)[:10]
    when = f"{'' if stamp[:10] == today else stamp[:10] + ' '}{stamp[11:16]} UTC"
    parts = [f"{fmt_count(count)} {words}{'s' if count == 1 else ''}"
             for count, words in ((len(diff.now), 'now answer'), (len(diff.gone), 'no longer answer')) if count]
    return f"Since the last run ({when}): {', '.join(parts) or 'the same hosts answer'}."


def complete(result: Mapping[str, object], outcome: Optional[Mapping[str, object]] = None) -> bool:
    """Whether a Ping probed every host it was asked: not stopped, not failed while probing (the worker's
    ``lookup_error`` with the rows that completed: a probe failure, or ping gone missing) and no host left
    unattempted or incomplete. One host's probe error is that host's (``host_state``), not the run's."""
    outcome = outcome or {}
    details = outcome.get('details') or {}
    return not (result.get('stopped') or outcome.get('stopped') or outcome.get('kind') in ('lookup_error', 'stopped')
                or details.get('unattempted') or details.get('attempted_incomplete'))


class Runs:
    """The controller's memory of Ping runs: per request key the last complete run, and for the job whose result is
    on screen the run it is compared with. The caller holds the controller's lock."""

    def __init__(self):
        self._keys = {}                 # the running job's request key
        self._baselines = OrderedDict()  # request key -> run_record, least recently run first
        self._before = {}               # the job on screen -> the run_record it replaced (None for a first run)

    def started(self, job: str, inputs: Iterable[object], tcp_ports: Iterable[object] = ()) -> None:
        self._keys = {job: request_key(inputs, tcp_ports)}  # one Ping runs at a time: an older key never ended

    def ended(self, job: str, result: Optional[Mapping[str, object]], at: float,
              outcome: Optional[Mapping[str, object]] = None) -> None:
        """The job's result arrived (None for an error without one). Only a result with rows replaces what is on
        screen; only a complete one (``complete``) is compared and becomes its request's baseline."""
        key = self._keys.pop(job, None)
        rows = (result or {}).get('rows') or []
        if not rows:
            return
        self._before = {}
        if key is None or not complete(result, outcome):
            return
        self._before[job] = self._baselines.pop(key, None)
        self._baselines[key] = run_record(rows, result.get('icmp_available', True), at)
        while len(self._baselines) > KEPT:
            self._baselines.popitem(last=False)

    def previous(self, job: object) -> Optional[dict]:
        """The run the job on screen is compared with (a ``run_record``; its sets are frozen), or None."""
        return self._before.get(job)

    def forget(self) -> None:
        """Clear results: no earlier run is remembered; a Ping that runs now is the first of its request."""
        self._baselines.clear()
        self._before = {}
