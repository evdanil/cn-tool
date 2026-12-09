"""Get descriptions (ledger D-201): the Infoblox comment of the subnets of every saved Monitor target, read once and
saved under the target's key in the extra file beside the history file (``ping_extra``; the history file itself is
never changed), so the History list shows it without asking Infoblox again.

A job of type ``descriptions`` in the one-shot slot, like a names job beside a running Monitor: no module, no report,
no tool's attempt. ``plan`` reads the saved targets before any sign-in (none with a subnet: no sign-in, no request);
``lookup`` asks each distinct subnet once (``address_comments.fetch_network_comments``: the network's ``comment`` in
the session's network view, every view joined when none is set) and saves the descriptions in one short write
(``PingStore.save_descriptions``). A target is written only when every one of its subnets was answered, so a failure
leaves the description it had; a subnet with no comment clears it. A name or a single address has no description.
Stop leaves the history as it was.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)

NETWORKS_MAX = 512  # the distinct subnets one job asks for; the rest are left out and said
ENDED = ('done', 'empty', 'stopped', 'unreadable', 'unread', 'unsaved')
NOT_SAVED = 'The descriptions could not be saved. Check the configured history file and application logs.'
NOT_READ = 'The saved targets could not be read. Check the configured history file and application logs.'
_FIELDS = {'ended', 'targets', 'described', 'saved', 'networks', 'failed', 'left_out'}


def networks_of(targets: Sequence[str]) -> List[str]:
    """The subnets among ``targets``, as Infoblox names them (``10.1.2.0/24``), in their order and once each: a target
    with ``/`` that is a network. A name or a single address is none."""
    found = {}
    for target in targets:
        if '/' not in target:
            continue
        try:
            found[str(ipaddress.ip_network(target.strip(), strict=False))] = None
        except ValueError:
            continue
    return list(found)


def description(networks: Sequence[str], comments: Dict[str, str]) -> Optional[str]:
    """A target's description: its one subnet's comment, or ``10.1.2.0/24: Office; 10.1.3.0/24: Lab`` for several;
    None when none of them has a comment."""
    texts = [(network, comments[network]) for network in networks if comments.get(network)]
    if not texts:
        return None
    if len(networks) == 1:
        return texts[0][1]
    return '; '.join(f'{network}: {text}' for network, text in texts)


@dataclass
class Plan:
    """The saved targets with a subnet (``{key: networks}``) and the subnets one job asks for."""

    path: Any = None
    wanted: Dict[str, List[str]] = field(default_factory=dict)
    networks: List[str] = field(default_factory=list)
    left_out: int = 0
    unread: bool = False  # the history could not be read

    def result(self, ended=None, described=0, saved=0, failed=0):
        ended = ended or ('unread' if self.unread else 'empty')
        return dict(ended=ended, targets=len(self.wanted), described=described, saved=saved,
                    networks=len(self.networks), failed=failed, left_out=self.left_out)


def plan(ctx) -> Plan:
    """What a job asks: the history's saved targets read now (a history file not there yet has none; one that cannot
    be read gives a plan that says so)."""
    from cn_tool.utils.ping_history import history_file
    from cn_tool.utils.ping_store import PingStore, StoreError
    path = history_file(ctx)
    try:
        store = PingStore.open(path, write=False)
        if store is None:
            return Plan(path)
        with store:
            requests = store.request_targets()
    except StoreError as error:
        logger.warning('Reading the saved Monitor targets failed: %s', error)
        return Plan(path, unread=True)
    wanted = {key: networks for key, targets in requests if (networks := networks_of(targets))}
    every = list(dict.fromkeys(network for networks in wanted.values() for network in networks))
    return Plan(path, wanted, every[:NETWORKS_MAX], max(0, len(every) - NETWORKS_MAX))


def lookup(ctx, scope, planned: Plan, control, *, request_fn=None) -> Dict[str, Any]:
    """Ask Infoblox for the subnets of ``planned`` and save what it answered; the result (``valid_result``).

    @raise OperationCancelled: Stop was pressed (by ``control.checkpoint``): nothing was saved."""
    from cn_tool.utils.address_comments import fetch_network_comments
    from cn_tool.utils.ping_store import PingStore, StoreError
    view = getattr(scope, 'requested', '') or ''
    found = fetch_network_comments(ctx, [(network, view) for network in planned.networks], request_fn=request_fn,
                                   control=control)
    control.checkpoint()
    if found.unreadable:  # the account may not read networks: every subnet seems to have no comment, which is untrue
        return planned.result('unreadable', failed=len(planned.networks))
    comments = {network: text for (network, _), text in found.comments.items()}
    answered = set(planned.networks) - {network for network, _ in found.failures}
    texts = {key: description(networks, comments) for key, networks in planned.wanted.items()
             if answered.issuperset(networks)}
    described = sum(1 for text in texts.values() if text)
    try:
        store = PingStore.open(planned.path, write=True, create=False)
        saved = 0
        if store is not None:
            with store:
                saved = store.save_descriptions(texts, time.time())
    except StoreError as error:
        logger.warning('Saving subnet descriptions failed: %s', error)
        return planned.result('unsaved', described, 0, len(found.failures))
    return planned.result('done', described, saved, len(found.failures))


def stopped_result() -> Dict[str, Any]:
    """The result of a job stopped before it saved anything."""
    return Plan().result('stopped')


def _plural(count: int, one: str, many: str) -> str:
    return f'{count:,} {one if count == 1 else many}'


def message(result: Dict[str, Any]) -> str:
    """How the job ended, in sentences for the line beside Get descriptions."""
    ended = result['ended']
    if ended == 'stopped':
        return 'Getting descriptions was stopped. Nothing was changed.'
    if ended == 'empty':
        return 'No saved target has a subnet to describe.'
    if ended == 'unreadable':
        return 'This account may not read subnet descriptions in Infoblox. Nothing was changed.'
    if ended == 'unsaved':
        return NOT_SAVED
    if ended == 'unread':
        return NOT_READ
    lines = [f"{_plural(result['described'], 'saved target has', 'saved targets have')} a description, of "
             f"{_plural(result['targets'], 'target', 'targets')} with subnets."]
    if result['failed']:
        lines.append(f"{_plural(result['failed'], 'subnet', 'subnets')} could not be read; "
                     'their targets keep what they had.')
    if result['left_out']:
        lines.append(f"Only the first {NETWORKS_MAX:,} subnets were asked; "
                     f"{_plural(result['left_out'], 'subnet was', 'subnets were')} left out.")
    return ' '.join(lines)


def classify(result: Dict[str, Any]) -> Dict[str, Any]:
    """The outcome in the shape every job's outcome has (``protocol.validate``)."""
    ended, failed = result['ended'], result['failed']
    if ended == 'stopped':
        kind = 'stopped'
    elif ended in ('unreadable', 'unread', 'unsaved') or (failed and failed >= result['networks']):
        kind = 'lookup_error'
    elif failed or result['left_out']:
        kind = 'partial'
    else:
        kind = 'matched' if result['described'] else 'no_match'
    return dict(kind=kind, message=message(result), matched_count=result['described'], invalid_count=0,
                resolution_error_count=failed, miss_count=max(0, result['targets'] - result['described']),
                warning_count=0, stopped=ended == 'stopped', details=dict(ended=ended))


def valid_result(result: Any) -> bool:
    """Whether ``result`` is a descriptions job's result as it may cross the pipe."""
    return (isinstance(result, dict) and set(result) == _FIELDS and result['ended'] in ENDED and
            all(type(result[name]) is int and 0 <= result[name] <= 2**63 - 1 for name in _FIELDS - {'ended'}))

