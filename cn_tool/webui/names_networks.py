"""The real Infoblox networks a names job lists (owner's report on 0.16.0: "no record" for hosts Infoblox has).

A target network of a Ping or a Monitor is what the user typed, not an object of the grid: a /25 typed for a group of
hosts may sit in a /23 network, and a /22 may hold four /24 networks. Asked for the addresses of a CIDR that is no
network of the view, the grid answers its 400 "<cidr> does not match any network", which ``utils.api`` reads as a
miss and not a failure (an empty list would say as little), and a list that names no address was once taken to mean
that none of them has a record. So a target is never listed as it was typed. ``answer`` covers the addresses of the
job's targets, walked as one in the job's order, with the networks Infoblox holds, in each view the job searches, a
group at a time (``_Walk``): the first address a view still waits for, in each view that waits for it, its network
looked up in each of them and then their lists read, so that an address is settled in every view before the next
group begins (those another view has settled first). In each view of a group:

- it finds the network that holds the first address not covered yet, with the Subnet screen's address lookup
  (``subnet_request.WAPI_URIS[version]['contains']``, ``network?contains_address=``; the grid answers it for one view,
  so it is asked in each view as ``cn subnet`` asks it), or takes it from what the session already found (``Known``);
- it lists that network (``names_lookup._network_answer``: every address, or the used ones of a network larger than
  ``LISTED_MAX``) when that costs less than asking its addresses of the job one by one (``network_threshold``, with
  the lookup already paid), takes the job's addresses it holds, of every target, and goes on with the next one not
  covered. A list is read once a job (``Job.lists``). A list of used addresses is read a page at a time: the grid
  says after the first whether more follow, and the next is read only while the job's addresses no page has named
  are at least two for each page that may remain, as a page weighs two (``PAGE_WEIGHT``, ``_Walk._paging``); else
  the list stops, the network is asked one by one for the rest of the job, and so are its addresses not named;
- where no network holds the address asked, it goes on after the block around that address, larger with each miss
  of its target in a row (``HOLES``: the address, its /28, its /24), so that a gap of a target is stepped over; one
  more miss in a row ends the view's search for that target. A lookup that fails sends what is left of its target
  one by one.

The networks of one job cost at most ``names_lookup.NETWORK_REQUESTS_MAX`` requests, the lookups and the pages
together, beside the job's time: what is not reached then waits for the next job, which goes on from the networks
found. The cap falls between groups: a group's lists are read in all of its views or, when the job cannot pay for
them all (``Job.reserved`` holds what the group has yet to read), in none, and the lookups already made are kept
(``Known``). So what a group answered reaches the cache with its age, and the next job goes on with the next group;
before, each view was walked whole in turn, and a first view that spent the cap left every address to the next job,
which did the same (found in code review). Only a list of used addresses that the cap stops after its first page
leaves the addresses it did not name to the next job whatever the other views said of them. A stop keeps the groups
done. A refresh job (History's lookup, **Refresh names**) asks every address again, the answers longest ago first
across all its targets and its single addresses (``names_lookup._oldest_first``), so each one goes on where the last
stopped and no target waits behind another.

No group is left to the next job when that job could do no better (Codex's re-review): every job settles something.
A group whose lists alone, with its lookups that find no network (which no job keeps), are more than the whole cap
(eighteen views holding the same /19: 162 pages) is asked one by one, by ``fetch``'s own budgets (``NAMES_MAX``
addresses a job, each in every view, and the job's time). A group that began its job and found no network the next
job would know is asked one by one, not left again, when the cap stops its lookups (more views missing than the cap)
or a list of its used addresses; and when the job's time runs out inside it, its networks (or, still looking them up,
its target) are asked one by one in the session from then on (``Found.slow``, ``NamesCache.oversized``).

An address takes its records from the lists that name it, in view order. A list of a whole network names every one of
its addresses, so an address it leaves out is asked one by one, and so is one a list cut short did not reach (the
network is asked one by one from then on, in this job too: ``Job.oversized``, and in the session's next jobs when
the grid's pages ran out); an address that a whole list of the used addresses leaves out is unused there (status
UNUSED, as when it is asked alone). An address no list named is asked
one by one, and only that answer can say "no record". A list that fails fails its addresses, as before.

Views: a view says nothing of an address it stepped over (the one looked up has no record there, as asking it alone
would say; the others of the block are not looked up) or that is left when its search ended. Such an address takes
its records from the other views' lists, and is asked one by one when none names it. So a view whose network holds a
target's address is missed only when that network is smaller than the block stepped over and holds none of the
addresses looked up (before, a view's first miss ended its search for the whole target). That is a known wrong name,
kept for its cost: view a holds only 10.1.2.128/25 and view b 10.1.2.0/24, the target is the /24; a looks up .1, .2
and .16, finds nothing, and its /24 step goes over its /25, so .200 shows b's record alone where asking it alone shows
both (``tests/test_webui_names_networks.py``). Asking every stepped-over address alone in every view would cost one
request an address and a view wherever a network is in one view only, the common case. The page's remedy is to ask
that address alone: the IP page (**Look up in IP** from the address's row actions), or a Ping of it; **Refresh names**
asks again for the whole result (the page never gives it rows) and answers the same.

No NiceGUI and no pipe. ``names_lookup`` is read inside functions, as a module's part reads its home.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from heapq import heappop, heappush
from ipaddress import ip_address, ip_network
from threading import Lock

from cn_tool.core.operation import OperationCancelled

KNOWN_MAX = 4096  # real networks a session remembers, every view together
# The block stepped over around an address that no network of the view holds, by the misses in a row so far; one miss
# more ends the view's search for the target.
HOLES = {4: (32, 28, 24), 6: (128, 112, 64)}


class Known:
    """The networks Infoblox holds, as the session has found them: ``(view asked, network)`` -> the view's name in the
    answer. At most ``limit``, the oldest dropped first. A session keeps one (``NamesCache.networks``), forgotten
    with the names; a job without one keeps its own."""

    def __init__(self, limit=KNOWN_MAX):
        self.limit, self._lock, self._found = limit, Lock(), OrderedDict()

    def __len__(self):
        with self._lock:
            return len(self._found)

    def find(self, view, address):
        """``(network, view name)`` of the known network of ``view`` ('' for a request that names none) that holds
        ``address``, or None."""
        value = ip_address(address)
        with self._lock:
            held = [(network, label) for (asked, _), (network, label) in self._found.items()
                    if asked == view and value in network]
        return max(held, key=lambda found: found[0].prefixlen, default=None)

    def add(self, view, network, label):
        with self._lock:
            self._found.pop((view, str(network)), None)
            self._found[(view, str(network))] = (network, label)
            while len(self._found) > self.limit:
                self._found.popitem(last=False)

    def drop(self, view, network):
        with self._lock:
            self._found.pop((view, str(network)), None)

    def clear(self):
        with self._lock:
            self._found.clear()


@dataclass
class Listed:
    """A network's list as a job read it: what it says of the job's addresses, for every target it holds."""
    failed: bool
    truncated: bool  # not read to the end: an address it did not name is not known
    whole: bool  # every address of the network (else the used ones only)
    label: str  # the view's name in the answer
    index: dict  # address -> the items that name it, the job's addresses only
    later: bool = False  # read no further for the job's cap: what it did not name waits for the next job


class Job:
    """What the target networks of one names job share: the networks found (``known``, the session's when given), the
    lists read (``lists``, once each), the networks asked one by one (``oversized``: those of earlier jobs, and those
    whose list was cut short in this one, also in ``cut_short``), and what the networks cost (``requests``, at most
    ``budget``). ``wanted`` are the job's addresses: a list keeps what it says of them only."""

    def __init__(self, request=None, known=None, oversized=(), budget=None, wanted=None):
        from . import names_lookup as home
        self.request, self.known = request, Known() if known is None else known
        self.oversized, self.cut_short = set(oversized), []
        self.budget = home.NETWORK_REQUESTS_MAX if budget is None else budget
        self.wanted = wanted
        self.lists, self.requests, self.listed = {}, 0, 0
        self.reserved = 0  # requests a group has yet to send for the lists it is reading

    def send(self, ctx, uri, **kwargs):
        from cn_tool.utils import api
        self.requests += 1
        return (self.request or api.request_result)(ctx, uri, **kwargs)

    def affords(self, cost):
        return self.requests + self.reserved + cost <= self.budget


@dataclass
class Found:
    """What ``answer`` made of one target's addresses: each address is in exactly one of the first five."""
    items: dict = field(default_factory=dict)  # address -> the grid's items that name it, every view in view order
    loose: list = field(default_factory=list)  # to be asked one by one
    failed: list = field(default_factory=list)  # a list that holds it failed
    cut: list = field(default_factory=list)  # left for another job: the networks of the job cost what they may
    left: list = field(default_factory=list)  # not settled when the job was stopped or its time was up
    stopped: bool = False
    # The networks of a group that began the job and found nothing new, still being read when the job stopped (or
    # its target, still being looked up): should its time be up, no job could do more (``fetch`` asks them one by
    # one from then on, ``NamesCache.oversized``).
    slow: list = field(default_factory=list)


def _contains(ctx, address, view, send):
    """The Subnet screen's lookup of the network that holds ``address``, in ``view`` ('' : the request names none)."""
    from cn_tool.modules.subnet_request import WAPI_URIS
    from cn_tool.utils.network_views import request_in_views
    uri = WAPI_URIS[ip_address(address).version]['contains'].format(address=address)
    return request_in_views(ctx, {address: uri}, (view,) if view else (), request_fn=send)[address][0][1]


def _holder(result, address, view):
    """``(network, its view's name)`` of the most specific network of ``result`` that holds ``address``, or None."""
    from cn_tool.utils.network_views import _items_of
    value, best = ip_address(address), None
    for item in _items_of(result) if result.ok else ():
        try:
            network = ip_network(str(item.get('network') or ''), strict=False)
        except (AttributeError, ValueError):
            continue
        if value in network and (best is None or network.prefixlen > best[0].prefixlen):
            best = (network, str(item.get('network_view') or view))
    return best


def _listed(listing, network, label, wanted, home, later=False):
    """``Listed`` of a network's list (``_network_answer``) that did not vanish."""
    from cn_tool.utils.network_views import _items_of
    index = {}
    for item in _items_of(listing) if listing.ok else ():
        if isinstance(item, dict):
            address = home.canonical(item.get('ip_address'))
            if address is not None and (wanted is None or address in wanted):
                index.setdefault(address, []).append(item)
    return Listed(bool(listing.failed), bool(listing.ok and listing.truncated), home.listed_whole(str(network)), label,
                  index, later)


def answer(ctx, held, views, inner, job=None, *, target_of=None, note=None, settled=None):
    """``Found`` for ``held`` (the job's addresses of its target networks, canonical, in the order to ask them: for a
    refresh, the oldest answers first, across the targets) in each of ``views`` (none: the request names no view).
    ``target_of`` maps an address to its target network (none: one target): a target's lookups that miss, or one
    that fails, end the search for that target only. ``inner`` is the job's control: its checkpoint is read before
    every request and raises when the job is stopped or its time is up, and what is not settled then is ``left``.
    ``job`` is the job's ``Job``; ``note(result)`` is told of every answer (the job's breaker and refusal), and
    ``settled(count)`` of the addresses the walk settles in every view as it goes (not those it leaves to be asked
    one by one), for the job's progress."""
    from . import names_lookup as home
    job = Job() if job is None else job
    found = Found()
    walk = _Walk(job, note or (lambda result: None), held, tuple(views) or ('',), (target_of or {}).get,
                 settled or (lambda count: None))
    left = set()
    try:
        walk.run(ctx, inner, home)
    except OperationCancelled:
        found.stopped = True
        left = walk.unfinished()
        if walk.hopeless:
            found.slow = [str(read.network) for read in walk.reading] or ([walk.target] if walk.target else [])
    for address in held:
        if address in walk.loose:
            found.loose.append(address)
        elif address in walk.failed:
            found.failed.append(address)
        elif address in walk.cut:
            found.cut.append(address)
        elif address in left:
            found.left.append(address)
        elif walk.items[address]:
            found.items[address] = walk.items[address]
        else:  # no list named it: only asking it alone can say that it has no record
            found.loose.append(address)
    return found


def _key(value):
    """An address's place among the job's, by value: the IPv4 ones before the IPv6 ones."""
    return (value.version << 128) + int(value)


class _Lane:
    """One view's part of the walk: the addresses it has not settled (``waiting``), in the job's order (``head``) and
    by value (``take``: the ones a network or a block holds), its misses in a row by target and the networks it looked
    for again."""

    def __init__(self, order, values):
        self.order, self.waiting, self.next = order, set(order), 0
        keyed = sorted((_key(values[address]), address) for address in order)
        self.keys, self.addresses = [key for key, _ in keyed], [address for _, address in keyed]
        self.misses, self.retried = {}, set()

    def head(self):
        """The place in the job's order of the first address this view still waits for (``len(order)``: none)."""
        while self.next < len(self.order) and self.order[self.next] not in self.waiting:
            self.next += 1
        return self.next

    def take(self, network):
        """The addresses ``network`` holds that this view waits for, which it settles now (by value)."""
        low = bisect_left(self.keys, _key(network.network_address))
        high = bisect_right(self.keys, _key(network.broadcast_address))
        taken = [address for address in self.addresses[low:high] if address in self.waiting]
        del self.keys[low:high], self.addresses[low:high]
        self.waiting.difference_update(taken)
        return taken

    def drop(self, addresses):
        """``addresses`` settled otherwise (a target's search ended, an address left to the next job)."""
        gone = [address for address in addresses if address in self.waiting]
        self.waiting.difference_update(gone)
        return gone

    def put(self, addresses, values, position):
        """``addresses`` back to wait (a remembered network that no longer lists: looked for again)."""
        for address in addresses:
            key = _key(values[address])
            at = bisect_left(self.keys, key)
            self.keys.insert(at, key)
            self.addresses.insert(at, address)
        self.waiting.update(addresses)
        self.next = min([self.next] + [position[address] for address in addresses])


@dataclass
class _Read:
    """A list a group reads: ``pending`` are the addresses it holds that its view waits for."""
    view: str
    network: object
    label: str
    fresh: bool
    pending: list
    cost: int


class _Walk:
    """What ``answer`` gathers: ``items`` (address -> what the lists say of it), and the addresses to be asked one by
    one (``loose``), failed with a list (``failed``) and left for another job (``cut``).

    It goes a group at a time: the first address of the job's order that a view still waits for (one that another
    view has settled before any other, ``partial``), in each view that waits for it. Its network is looked up in each
    of them first, then their lists are read, every one or, when the job cannot pay for them all, none: so the cap
    falls between groups, and an address is settled in every view before the next is begun. What the views of a group
    settled is done (``settled``); what the job's cap or its stop leaves is left whole for the next job."""

    def __init__(self, job, note, held, views, target_of, settled):
        self.job, self.note, self.views, self.target_of, self.settled = job, note, views, target_of, settled
        self.order = list(held)
        self.position = {address: number for number, address in enumerate(self.order)}
        self.values = {address: ip_address(address) for address in self.order}
        self.items = {address: [] for address in self.order}
        self.loose, self.failed, self.cut = set(), set(), set()
        self.lanes = {view: _Lane(self.order, self.values) for view in views}
        self.partial, self.queued = [], set()  # places of addresses one view settled and another waits for
        self.group = set()  # what the group in hand took out of its views: not settled until it ends
        # The group's lists being read, its target, and whether a next job could do more for them (``Found.slow``).
        self.reading, self.target, self.hopeless = [], None, False

    def run(self, ctx, inner, home):
        while (head := self._head()) is not None:
            self._group(ctx, head, [view for view in self.views if head in self.lanes[view].waiting], inner, home)
            self._close()

    def unfinished(self):
        """What a stop leaves: the addresses a view still waits for, and the group in hand."""
        return set(self.group).union(*(lane.waiting for lane in self.lanes.values()))

    def _head(self):
        while self.partial:
            address = self.order[self.partial[0]]
            if any(address in lane.waiting for lane in self.lanes.values()):
                return address
            self.queued.discard(heappop(self.partial))
        place = min(lane.head() for lane in self.lanes.values())
        return self.order[place] if place < len(self.order) else None

    def _took(self, addresses):
        self.group.update(addresses)
        return addresses

    def _close(self):
        """The group is done: what every view has settled is told (``settled``); what another view still waits for
        comes first in the next groups."""
        done = 0
        for address in self.group:
            if any(address in lane.waiting for lane in self.lanes.values()):
                if address not in self.queued:
                    self.queued.add(address)
                    heappush(self.partial, self.position[address])
            elif address not in self.loose and (self.items[address] or address in self.failed
                                                or address in self.cut):
                done += 1
        self.group.clear()
        if done:
            self.settled(done)

    def _leave(self, addresses):
        """``addresses`` wait for the next job, in every view."""
        self.cut.update(addresses)
        for lane in self.lanes.values():
            self._took(lane.drop(addresses))
        self._took(addresses)

    def _group(self, ctx, head, views, inner, home):
        """One group. No unit of it is left to the next job when that job could do no better, so that every job
        settles something: a group whose lists alone (with the lookups that find no network, which no job keeps) are
        more than the whole cap is asked one by one; and one that began the job (``began``) and found no network
        that the next job would know (``found``) is asked one by one, not left again, when the cap stops its lookups
        or a list of its used addresses; its networks are, when its time runs out (``Found.slow``)."""
        job, target = self.job, self.target_of(head)
        began, found, redo = job.requests == 0, 0, 0
        self.reading, self.target, self.hopeless = [], target, False
        holders = []
        for view in views:  # the network that holds the head in each of its views
            lane = self.lanes[view]
            holder, fresh = job.known.find(view, head), False
            if holder is None:
                if not job.affords(1) and began and not found:  # lookups no job keeps, more than the cap
                    self.loose.update(self._target(target))
                    return
                if not job.affords(1):  # the networks cost what they may in this job: the rest waits for the next
                    self._leave(set().union(*(lane.waiting for lane in self.lanes.values())))
                    return
                self.hopeless = began and not found and job.requests > 0  # its lookups so far: misses alone
                inner.checkpoint()
                result = _contains(ctx, head, view, job.send)
                self.note(result)
                if result.failed:  # the network cannot be found: what is left of the target is asked one by one
                    self.loose.update(self._took(lane.drop([address for address in lane.waiting
                                                            if self.target_of(address) == target])))
                    continue
                holder, fresh = _holder(result, head, view), True
                if holder is None:  # no network of this view holds the head: it has no record here
                    redo += 1  # not remembered: the next job looks it up again
                    lane.misses[target] = lane.misses.get(target, 0) + 1
                    holes = HOLES[self.values[head].version]
                    if lane.misses[target] > len(holes):  # a gap too wide to step over: this view says nothing more
                        self._took(lane.drop([address for address in lane.waiting
                                              if self.target_of(address) == target]))
                    else:  # stepped over
                        self._took(lane.take(ip_network((head, holes[lane.misses[target] - 1]), strict=False)))
                    continue
                found += 1
                job.known.add(view, *holder)
            lane.misses[target] = 0
            holders.append((view, holder, fresh))
        self.hopeless, reads = False, []
        for view, (network, label), fresh in holders:  # what each holder's network costs: a list, or nothing
            pending = self._took(self.lanes[view].take(network))
            listed = job.lists.get((view, str(network)))
            if listed is not None:
                self._settle(pending, listed)
            elif str(network) in job.oversized or len(pending) < home.network_threshold(network, found=True):
                self.loose.update(pending)  # a list would cost more than asking them alone
            else:
                reads.append(_Read(view, network, label, fresh, pending,
                                   home.pages_of(network) if home.listed_whole(str(network)) else 1))
        cost = sum(read.cost for read in reads)
        if cost + redo > job.budget:  # more than any job may send for them: their addresses are asked one by one
            for read in reads:
                self.loose.update(read.pending)
            return
        if not job.affords(cost):  # the lists of the group, all of them or none: what they hold waits for the next job
            for read in reads:
                self._leave(read.pending)
            return
        job.reserved, self.reading, self.hopeless = cost, reads, began and not found
        try:
            for read in reads:
                job.reserved -= read.cost
                self._read(ctx, read, inner, home)
        finally:
            job.reserved = 0
        self.reading, self.hopeless = [], False

    def _target(self, target):
        """What every view still waits for of ``target``, out of the walk."""
        gone = set()
        for lane in self.lanes.values():
            gone.update(self._took(lane.drop([address for address in lane.waiting
                                              if self.target_of(address) == target])))
        return gone

    def _read(self, ctx, read, inner, home):
        job, lane, key = self.job, self.lanes[read.view], (read.view, str(read.network))
        whole, stopped = home.listed_whole(str(read.network)), []
        listing = home._network_answer(ctx, str(read.network), (read.view,) if read.view else (), inner, job.send,
                                       None if whole else self._paging(read.pending, stopped, home))
        job.listed += 1
        self.note(listing)
        if not listing.failed and not listing.ok:  # "does not match any network": split or deleted since found
            job.known.drop(read.view, read.network)
            if read.fresh or key in lane.retried:
                self.loose.update(read.pending)
            else:  # it was remembered from an earlier job: look for the network that holds them now
                lane.retried.add(key)
                lane.put(read.pending, self.values, self.position)
            return
        listed = job.lists[key] = _listed(listing, read.network, read.label, job.wanted, home, stopped == ['cap'])
        if listed.truncated and not listed.later:  # asked one by one from now on, in this job
            job.oversized.add(str(read.network))
            if not stopped:  # the grid's pages ran out: and in the session's next jobs too
                job.cut_short.append(str(read.network))
        self._settle(read.pending, listed)

    def _settle(self, pending, listed):
        later = []
        for address in pending:
            if listed.failed:
                self.failed.add(address)
            elif address in listed.index:
                self.items[address].extend(listed.index[address])
            elif listed.later:  # a list the job's cap stopped: the next job reads it again
                later.append(address)
            elif listed.whole or listed.truncated:  # a list that does not cover it: asked alone
                self.loose.add(address)
            else:  # not among the used addresses of a network that holds it: unused, as asked alone
                self.items[address].append(dict(ip_address=address, names=[], status='UNUSED',
                                                network_view=listed.label, objects=[]))
        if later and self.hopeless:  # the cap stopped it in a group the next job could not read further
            self.loose.update(later)
        elif later:
            self._leave(later)

    def _paging(self, pending, stopped, home):
        """``more`` for the list of a network's used addresses (``_network_answer``): read the next page only while the
        job can pay for it and the addresses of ``pending`` that no page has named yet are at least ``PAGE_WEIGHT``
        for each page that may remain; else ``stopped`` says why ('cap' or 'cost')."""
        wanted, named = set(pending), set()

        def more(items, pages):
            named.update(address for item in items if isinstance(item, dict)
                         and (address := home.canonical(item.get('ip_address'))) in wanted)
            if not self.job.affords(1):
                stopped.append('cap')
            elif len(wanted) - len(named) < home.PAGE_WEIGHT * (home.PAGES_MAX - pages):
                stopped.append('cost')
            return not stopped
        return more
