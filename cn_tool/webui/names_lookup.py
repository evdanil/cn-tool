"""Infoblox names for the addresses of a Ping result or a Monitor round (R4-08, plan S12).

A Ping or a Monitor never asks Infoblox. This is the separate job the user starts by ticking "Infoblox names": it
runs in the worker's one-shot slot after the result is on screen (or beside a Monitor), asks the grid for at most
``NAMES_MAX`` addresses, and keeps the answers for the session in a ``NamesCache``. Design:
``docs/plans/webui-r4-08-infoblox-names.md``.

A job is two steps. ``plan`` decides what to ask before anything is sent and before any sign-in: a job that has
nothing to ask ends there. ``lookup`` then asks: the IP lookup's object with a field list of its own (``NAMES_URI``),
once for each network view searched, as the IP lookup does (``request_in_views``, ``merge_view_results``). It sends no
PTR request, runs no module hook, saves no report and records no statistics run. It ends by itself when Infoblox is
slow (``BUDGET_SECONDS`` of wall time for one job, read at every request, so that only a request already on its way
outlives it) or gone (``BREAKER`` failures in a row of a kind that says the grid cannot be reached), and keeps what
was answered. Its one log line holds counts only: no address, no name.

**Asking by network.** A target that is a whole subnet is not asked address by address: Infoblox lists the addresses
of a network in one paged request, so a /22 costs a few requests where it cost 1,022. ``group`` decides which of the
job's addresses go that way (``network_threshold``); every other address keeps its own request. The subnet the user
typed is not trusted to be a network of the grid (a /25 may sit in a /23 network, a /22 may hold four /24 networks):
``names_networks.answer`` first finds the network Infoblox holds, with the Subnet screen's address lookup, and lists
that one, once a job for all the targets it holds; the networks of a job cost at most ``NETWORK_REQUESTS_MAX``
requests. A network of at most ``LISTED_MAX`` addresses is listed whole (``NETWORK_URI``): the answer for each
address is then the very answer of asking it alone, an unused address included (status UNUSED, not "no record"). A
larger network is asked for its used addresses only (``NETWORK_USED_URI``, the subnet lookup's "IP addresses"
request with this job's fields): an address of it that list does not name is unused, and when the list was cut short
(more used addresses than the grid's pages hold) the addresses it did not reach are asked one by one, as the network
is from then on. An address no list names is asked alone: only that answer says "no record".

The **Description** is not this module's to fetch. Infoblox keeps comments on the objects that use an address, and
the one function that reads them is issue 232's (``fetch_object_comments``). The names request asks for the
``objects`` references of each address and keeps them, in the worker only; ``lookup`` takes the comment reader as
``describe(ctx, refs, control)`` (see ``lookup``) and, without one, leaves every description unknown (``None``, which
is not an empty one, ``''``). R4-08c/d wire it (issue 232 has merged).

No NiceGUI and no pipe: the worker and the controller both use it.
"""
from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from threading import Lock

from cn_tool.core.operation import ControlledExecutor, OperationCancelled, OperationControl, controlled_map

from . import names_networks

NAMES_MAX = 1024  # addresses one job asks for one by one
CACHE_MAX = 65536  # addresses a session remembers (protocol.PING_ROWS_MAX)
COVER_MAX = CACHE_MAX  # addresses one job covers in all: those asked one by one and those of its networks
NETWORK_MIN = 16  # addresses of the job a network must hold to be asked as a network (see network_threshold)
NETWORKS_MAX = 16  # networks one job asks for
TARGETS_MAX = 64  # target networks a job considers
PAGE_ROWS, PAGES_MAX = 1000, 10  # utils.api.WAPI_PAGE_SIZE and WAPI_MAX_PAGES (a test holds them together)
LISTED_MAX = PAGE_ROWS * PAGES_MAX  # the largest network whose every address fits the pages: it is listed whole
# Requests one job's target networks may cost: the lookups of the networks Infoblox holds and the pages of their lists.
NETWORK_REQUESTS_MAX = NETWORKS_MAX * PAGES_MAX
# A page of a list costs as much as this many addresses asked one by one: a page of 1,000 rows is a big answer for
# the grid to build and for this side to read (``network_threshold``; ``names_networks`` reads on by it).
PAGE_WEIGHT = 2
CACHE_BYTES_MAX = 32 * 1024 * 1024  # and the characters of what it remembers about them (PING_PARTIAL_BYTES_MAX)
BUDGET_SECONDS = 120.0
BREAKER = 8
TEXT_MAX = 1024  # characters of a name, a status, a view or a description that are kept
RECORDS_MAX = 64  # records (network views) kept for one address, at most
REFS_MAX = 16  # object references kept for one record, for the description
REF_MAX = 512
ADDRESS_MAX = 64
JOB_MAX = 128
PROGRESS_EVERY = 32

# The IP lookup's object (modules.ip_request.ADDRESS_URI) with this job's own fields, so that ``cn ip`` stays as it is.
# ``objects``: the references of what uses the address, which is where its comments are (issue 232).
NAMES_URI = "ipv4address?ip_address={ip}&_return_fields=names,status,network_view,objects"
NAMES_URI_V6 = "ipv6address?ip_address={ip}&_return_fields=names,status,network_view,objects"
# Every address of a network (the grid lists them all, used or not: a /22 is 1,024 rows), with the fields above and
# the address, which a list has to name. For a network of at most LISTED_MAX addresses.
NETWORK_URI = "ipv4address?network={cidr}&_return_fields=ip_address,names,status,network_view,objects"
NETWORK_URI_V6 = "ipv6address?network={cidr}&_return_fields=ip_address,names,status,network_view,objects"
# Only the used addresses, for a larger network: the subnet lookup's request (modules.subnet_request.WAPI_URIS,
# "IP addresses") with the same fields.
NETWORK_USED_URI = "ipv4address?status=USED&network={cidr}&_return_fields=ip_address,names,status,network_view,objects"
NETWORK_USED_URI_V6 = "ipv6address?status=USED&network={cidr}&_return_fields=ip_address,names,status,network_view,objects"

FOR = ('ping', 'monitor', 'history')  # 'history': a round of the Monitor's History, its current names (D-202)
# How a job ended (the result's ``ended``, the outcome's ``details['ended']``): ``done``; ``budget`` (the time was
# up); ``breaker`` (the grid could not be reached); ``refused`` (a 401 in mid-job: the login is no longer accepted);
# ``stopped``; ``gone`` (the Monitor it was asked for is not the one the worker holds: nothing was asked).
ENDED = ('done', 'budget', 'breaker', 'refused', 'stopped', 'gone')
NO_RECORD = 'no record'
# The failures that say the grid cannot be reached (InfobloxResult.status): only these count towards the breaker.
_UNREACHABLE = frozenset({'timeout', 'connection_error', 'connection_lost', 'tls_error'})
_PUBLIC = ('view', 'name', 'status', 'comment')


def public(entry):
    """An entry as it leaves the worker: ``{'at', 'records': [{'view', 'name', 'status', 'comment'}]}`` (a copy,
    without the object references). ``comment`` is None while the description is not known."""
    return dict(at=entry['at'], records=[{key: record.get(key) for key in _PUBLIC} for record in entry['records']])


def _size(entry):
    return 64 + sum(len(value) for record in entry['records'] for key, value in record.items()
                    if isinstance(value, str)) + sum(len(ref) for record in entry['records']
                                                     for ref in record.get('refs') or ())


class NamesCache:
    """What the session knows: address -> ``{'at': time, 'records': [{'view', 'name', 'status', 'comment', 'refs'}]}``.

    An address Infoblox has no record of is kept with no records; a failed address is never kept. A record's
    ``comment`` is None until its description has been read (``pending``, ``set_comments``); ``refs`` are the
    references of the objects at the address, kept for that reading and never given out by ``get`` or ``find``. At
    most ``limit`` addresses and ``byte_limit`` characters, the oldest dropped first. In memory only."""

    def __init__(self, limit=CACHE_MAX, byte_limit=CACHE_BYTES_MAX):
        self.limit, self.byte_limit = limit, byte_limit
        self._lock = Lock()
        self._entries = OrderedDict()
        self._bytes = 0
        self.changes = 0  # moves whenever what the cache knows changed (the Monitor's live page joins once per value)
        # Networks whose list of used addresses was cut short: their addresses are asked one by one from then on.
        self.oversized = set()
        # The networks Infoblox holds, as the jobs found them: a Monitor's next job does not look for them again.
        self.networks = names_networks.Known()

    def __len__(self):
        with self._lock:
            return len(self._entries)

    @property
    def size(self):
        with self._lock:
            return self._bytes

    def known(self, address):
        with self._lock:
            return address in self._entries

    def get(self, address):
        with self._lock:
            entry = self._entries.get(address)
            return None if entry is None else public(entry)

    def ages(self, addresses):
        """``{address: at}`` of those of ``addresses`` that are known, under one lock."""
        with self._lock:
            return {address: entry['at'] for address in addresses if (entry := self._entries.get(address)) is not None}

    def find(self, addresses):
        """The entries of those of ``addresses`` that are known (``public`` copies)."""
        return {address: entry for address in addresses if (entry := self.get(address)) is not None}

    def view(self, addresses):
        """``find`` for many addresses under one lock: the ``public`` entries of those that are known."""
        with self._lock:
            return {address: public(entry) for address in addresses
                    if (entry := self._entries.get(address)) is not None}

    def _drop(self, address):
        entry = self._entries.pop(address, None)
        if entry is not None:
            self._bytes -= _size(entry)

    def update(self, entries):
        with self._lock:
            self.changes += 1
            for address, entry in entries.items():
                self._drop(address)
                kept = dict(at=entry['at'], records=[dict(record, refs=list(record.get('refs') or ()))
                                                     for record in entry['records']])
                self._entries[address] = kept
                self._bytes += _size(kept)
            while self._entries and (len(self._entries) > self.limit or self._bytes > self.byte_limit):
                self._drop(next(iter(self._entries)))

    def pending(self, addresses, limit=NAMES_MAX):
        """``{(address, view): refs}`` of the records of ``addresses`` whose description is not known yet, at most
        ``limit`` of them: what a ``describe`` function is asked."""
        found = {}
        with self._lock:
            for address in addresses:
                for record in (self._entries.get(address) or {}).get('records', ()):
                    if record['comment'] is None and len(found) < limit:
                        found[(address, record['view'])] = list(record['refs'])
        return found

    def set_comments(self, asked, texts):
        """Keep what a ``describe`` function answered for the keys of ``asked``: a text is the description (cut), a
        key it leaves out has none (''), and None (or anything else) leaves it unknown, to be asked again. Returns
        the addresses whose entry changed."""
        changed = []
        if not isinstance(texts, dict):
            return changed
        with self._lock:
            for address, view in asked:
                value = texts.get((address, view), '')
                entry = self._entries.get(address)
                if entry is None or not isinstance(value, str):
                    continue
                for record in entry['records']:
                    if record['view'] == view and record['comment'] is None:
                        self._bytes -= _size(entry)
                        record['comment'] = _cut(value)
                        self._bytes += _size(entry)
                        changed.append(address)
            self.changes += bool(changed)
        return list(dict.fromkeys(changed))

    def clear(self):
        with self._lock:
            self.changes += 1
            self._entries.clear()
            self._bytes = 0
            self.oversized.clear()
        self.networks.clear()


def canonical(text):
    """The address as Infoblox is asked for it, or None for what is no address (or one with a zone, or an IPv4
    address spelled as IPv6: no grid has those)."""
    from ipaddress import ip_address
    text = str(text or '').strip()
    if not text or '%' in text or len(text) > ADDRESS_MAX:
        return None
    try:
        address = ip_address(text)
    except ValueError:
        return None
    return None if getattr(address, 'ipv4_mapped', None) is not None else str(address)


def answered(result, tcp=()):
    """Whether a host answered: an ICMP reply, or a TCP port that is open or closed (``ping.ping_group_of``'s rule)."""
    status = str(result or '').strip().casefold()
    return (status == 'ok' or status.startswith('ok (')
            or any(str(value or '').strip().casefold() in ('open', 'closed') for value in tcp))


def ping_pairs(rows):
    """``(address, answered)`` of each row of a Ping result."""
    return [(row.get('Address'), answered(row.get('Result'), [value for key, value in row.items() if key.startswith('TCP ')]))
            for row in rows]


def monitor_pairs(rows):
    """``(address, answered)`` of each row of a Monitor's latest round (``MonitorLiveCache.rows``)."""
    return [(row[1], answered(row[2], [text for _, text in row[3]])) for row in rows]


def monitor_round(live, job):
    """Rows, target networks and complete-round count for the named Monitor."""
    if live is None or not job:
        return None, (), 0
    with live.lock:
        if live.job_id != job:
            return None, (), 0
        rows = live.rows
        blocks = getattr(live, 'blocks', None) or ()
        count = getattr(live, 'update', {}).get('current_rounds', 0)
    return rows, [str(block.network) for block in blocks if getattr(block, 'network', None) is not None], count


def networks_of(lines, limit=TARGETS_MAX):
    """The target lines that are a network, as canonical CIDR text, each once (at most ``limit``): "10.1.2.0/24",
    never a single address."""
    from ipaddress import ip_network
    found = []
    for line in lines:
        text = str(line or '').strip()
        if '/' not in text or '%' in text or len(text) > ADDRESS_MAX:
            continue
        try:
            network = ip_network(text, strict=False)
        except ValueError:
            continue
        if network.num_addresses > 1 and str(network) not in found:
            found.append(str(network))
            if len(found) == limit:
                break
    return found


def network_threshold(network, *, found=False):
    """How many of the job's addresses a network must hold to be asked as a network: a target network as typed
    (``group``), or a network Infoblox holds that the job ``found`` (``names_networks``).

    A cost comparison with a floor. Asked one by one the addresses cost one request each. A target costs one request
    to find the network Infoblox holds, a network found none, and the list costs ``pages`` requests: exactly one for
    each 1,000 of its addresses when it is listed whole (at most ``LISTED_MAX`` addresses: a /24 is one page, a /22
    two, a /19 nine), and at most ten for a larger one, which lists its used addresses only. Each page is a big answer
    for the grid to build and for this side to read: it weighs ``PAGE_WEIGHT`` (two) addresses. So: at least twice
    the pages, and the lookup, and never fewer than ``NETWORK_MIN``. A /24, a /22 or a /20 target is asked as a
    network from 16 addresses on, a /19 from 19, a /16 or an IPv6 /64 from 21: a target may be made of networks that
    are listed whole. A network found that is listed whole is listed from 16 of them, or 18 for a /19. One listed by
    its used addresses costs its first page: the grid says then whether more follow, and ``names_networks`` reads
    each next one only while the job's addresses it has not answered are at least ``PAGE_WEIGHT`` for each page that
    may remain; so it is listed from 16 too."""
    pages = 1 if found and network.num_addresses > LISTED_MAX else pages_of(network)
    return max(NETWORK_MIN, PAGE_WEIGHT * pages + (0 if found else 1))


def pages_of(network):
    """The pages of a network's list, at most: one for each 1,000 addresses when it is listed whole (a /24 is one, a
    /22 two, a /19 nine), ``PAGES_MAX`` for a larger one, whose used addresses only are listed."""
    return min(PAGES_MAX, -(-network.num_addresses // PAGE_ROWS))


def listed_whole(cidr):
    """Whether network ``cidr`` is asked for every address (it has at most ``LISTED_MAX``) and not only the used ones."""
    from ipaddress import ip_network
    return ip_network(cidr, strict=False).num_addresses <= LISTED_MAX


def group(candidates, networks, *, oversized=(), per_address=NAMES_MAX, max_networks=NETWORKS_MAX, cover=COVER_MAX):
    """Split the job's addresses (``candidates``: canonical, distinct, in the order they are wanted) into those asked
    by network and those asked one by one: ``(by_network, singles, later)``.

    ``by_network`` is ``{cidr: [addresses]}`` for the target ``networks`` that hold enough of them
    (``network_threshold``), at most ``max_networks`` (those that hold most first); an address in two target networks
    belongs to the larger one, so it is asked once. A network in ``oversized`` is never asked as one. ``singles`` are
    the other addresses, in order, at most ``per_address``. ``later`` counts the addresses left for another job;
    one job covers ``cover`` addresses at most."""
    from ipaddress import ip_address, ip_network
    parsed = []
    for text in list(networks)[:TARGETS_MAX]:
        try:
            network = ip_network(text, strict=False)
        except ValueError:
            continue
        if str(network) not in oversized and all(str(network) != str(seen[0]) for seen in parsed):
            parsed.append((network, network.version, int(network.network_address), int(network.broadcast_address)))
    parsed.sort(key=lambda item: item[0].prefixlen)  # the larger network first: it takes what a smaller one shares
    members = {str(item[0]): [] for item in parsed}
    loose = []
    for address in candidates[:cover]:
        value = ip_address(address)
        number, version = int(value), value.version
        home = next((item[0] for item in parsed if item[1] == version and item[2] <= number <= item[3]), None)
        if home is None:
            loose.append(address)
        else:
            members[str(home)].append(address)
    enough = sorted((cidr for cidr, held in members.items() if len(held) >= network_threshold(ip_network(cidr))),
                    key=lambda cidr: -len(members[cidr]))[:max_networks]
    by_network = {cidr: members[cidr] for cidr in enough}
    grouped = {address for held in by_network.values() for address in held}
    singles = [address for address in candidates[:cover] if address not in grouped]
    later = max(0, len(singles) - per_address) + max(0, len(candidates) - cover)
    return by_network, singles[:per_address], later


def distinct(texts, limit=None):
    """The canonical addresses of ``texts``, each once, in order (at most ``limit``)."""
    found = list(dict.fromkeys(address for text in texts if (address := canonical(text)) is not None))
    return found if limit is None else found[:limit]


def choose(pairs, known=lambda address: False, *, refresh=False, limit=NAMES_MAX):
    """The addresses one job asks for, and how many more are left for a later one.

    Distinct addresses, those that answered first and then the others, each in the order given; without ``refresh``
    the ones ``known(address)`` says the session has are left out. At most ``limit``."""
    first, rest, seen = [], [], set()
    for text, up in pairs:
        address = canonical(text)
        if address is None or address in seen:
            continue
        seen.add(address)
        if refresh or not known(address):
            (first if up else rest).append(address)
    wanted = first + rest
    return wanted[:limit], max(0, len(wanted) - limit)


def _cut(value):
    return str(value or '').strip()[:TEXT_MAX]


def records_of(items, limit=RECORDS_MAX):
    """The records of one address from the grid's answer: one for each object (a network view that holds it), at
    most ``limit``. A record with no object at the address has no description (''); one with objects has an unknown
    one (None) and keeps their references."""
    records = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if len(records) >= min(limit, RECORDS_MAX):
            break
        names = item.get('names')
        name = ', '.join(str(part) for part in names if part) if isinstance(names, (list, tuple)) else names
        objects = item.get('objects')
        refs = [ref for ref in objects if isinstance(ref, str) and 0 < len(ref) <= REF_MAX][:REFS_MAX] if isinstance(
            objects, (list, tuple)) else []
        records.append(dict(view=_cut(item.get('network_view')), name=_cut(name), status=_cut(item.get('status')),
                            comment=None if refs else '', refs=refs))
    return records


def cells(entry):
    """The three cells of an address: ``{'name', 'status', 'description'}``.

    An address without a record says so in ``name`` only; a description that is empty or not known is an empty cell.
    With records in several network views each value names its view ("gw-1 (default); gw-1-lab (lab)"); a
    description that is the same in every view is said once."""
    records = (entry or {}).get('records') or []
    if entry is None:
        return dict(name='', status='', description='')
    if not records:
        return dict(name=NO_RECORD, status='', description='')
    def joined(key):
        values = [record[key] or '' for record in records]
        if len(records) == 1 or (key == 'comment' and len(set(values)) == 1):
            return values[0]
        return '; '.join(f"{value} ({record['view']})" if record['view'] else value
                         for value, record in zip(values, records) if value)
    return dict(name=joined('name'), status=joined('status'), description=joined('comment'))


class _Halt:
    """The job's own stop: the user's stop, the time budget, or a reason of the fetch itself (the breaker, a refusal).

    ``is_set`` reads the clock, so every checkpoint (each address, and each per-view request) sees the deadline."""

    def __init__(self, stop, clock=time.monotonic, budget=BUDGET_SECONDS):
        self.stop, self.clock, self.reason = stop, clock, ''
        self.deadline = clock() + budget

    def is_set(self):
        if not self.reason and self.clock() >= self.deadline:
            self.reason = 'budget'
        return bool(self.reason) or self.stop.is_set()

    def end(self, reason):
        self.reason = self.reason or reason

    def remaining(self):
        return max(0.0, self.deadline - self.clock())

    def control(self):
        """An ``OperationControl`` on this stop, with ``remaining()``: the seconds the job still has."""
        control = OperationControl(self, lambda stage: None)
        control.remaining = self.remaining
        return control

    def ended(self):
        return 'stopped' if self.stop.is_set() else self.reason or 'done'


@dataclass
class Fetched:
    entries: dict = field(default_factory=dict)  # address -> entry (with ``refs``), for every address answered
    failed: list = field(default_factory=list)  # the addresses whose lookup failed
    ended: str = 'done'
    asked: int = 0
    # Networks asked one by one from now on: their list was cut short by the grid's page limit, or outlasted a job.
    oversized: list = field(default_factory=list)
    deferred: int = 0  # addresses of the networks left for another job (the job's caps)
    listed: int = 0  # networks Infoblox holds that were listed
    network_requests: int = 0  # the requests of the networks: finding them, and their pages
    after: int = 0  # addresses of the networks asked one by one after all


def _network_answer(ctx, cidr, views, inner, request, more=None):
    """The addresses of network ``cidr``: one paged request for each of ``views`` (none: unscoped), merged. Every
    address when the network has at most ``LISTED_MAX`` of them, else the used ones (``listed_whole``).

    The pages are followed here, one request each (``paged=True`` with one page, then the grid's ``_page_id``), so
    that the job's stop and its time are read before every page (``inner.checkpoint``, which raises). At most
    ``PAGES_MAX`` pages a view; ``truncated`` says that more were left. A failing page is the network's failure.
    ``more(items, pages)``, told of each page that has a next one (its items, and the pages read), says whether to read
    on: when it says no, the answer is ``truncated`` as well."""
    import json
    from dataclasses import replace
    from urllib.parse import quote

    from cn_tool.utils import api
    from cn_tool.utils.network_views import _items_of, merge_view_results, request_in_views

    def one_page(ctx, uri, **kwargs):
        return (request or api.request_result)(ctx, uri, **kwargs, max_pages=1)

    whole, v6 = listed_whole(cidr), ':' in cidr
    base = ((NETWORK_URI_V6 if whole else NETWORK_USED_URI_V6) if v6 else
            (NETWORK_URI if whole else NETWORK_USED_URI)).format(cidr=cidr)
    answers = []
    for view in views or ('',):
        items, uri, last = [], base, None
        for page in range(1, PAGES_MAX + 1):
            inner.checkpoint()
            last = request_in_views(ctx, {cidr: uri}, (view,) if view else (), request_fn=one_page, paged=True)[cidr][0][1]
            if not last.ok:
                break
            items.extend(_items_of(last))
            if not last.next_page_id or (more is not None and page < PAGES_MAX and not more(_items_of(last), page)):
                break
            uri = f"{base}&_page_id={quote(last.next_page_id, safe='')}"
        answers.append(replace(last, items=items, content=json.dumps(items).encode(),
                               truncated=bool(last.next_page_id)) if last.ok else last)
    return merge_view_results(answers)


def fetch(ctx, addresses, views, control, *, networks=None, request=None, clock=time.monotonic, now=time.time,
          budget=BUDGET_SECONDS, breaker=BREAKER, halt=None, known=None, oversized=(), per_address=NAMES_MAX,
          ages=None):
    """Ask Infoblox for each of ``addresses`` (canonical, distinct), once for each of ``views`` (none: unscoped), and
    for the addresses of ``networks`` (``{cidr: [addresses]}``, see ``group``) by network, the networks first.

    A target network is covered by the networks Infoblox holds (``names_networks.answer``, with ``known``, the
    session's ``Known``, and ``oversized``, the networks asked one by one from now on), each listed once for every
    target it holds, the lookups and the pages costing at most ``NETWORK_REQUESTS_MAX`` requests (the rest is left
    for another job). Of its addresses, one a list names gets its records (an unused one too: the same answer as
    asking it alone). One that no list names, or that a list cut short did not reach, is asked one by one with
    ``addresses``, at most ``per_address`` of them in all (the rest is left for another job): only that answer can
    say it has no record. A list that failed fails its addresses. The stop, the time and the breaker hold for a page
    as for an address. The targets' addresses are walked as one, in the order given, target after target; with
    ``ages`` (``{address: at}`` of a refresh) the oldest answers first, never answered first, across the targets, and
    the addresses asked one by one are taken in that order too, the single ones and those the networks left together.

    ``ended`` says how it ended (``ENDED``). Once the time is up nothing more is sent, not for another address and
    not for another view of an address in hand: only the requests already on their way finish. What was answered
    before is kept in every case. ``request`` is ``api.request_result``; ``halt`` is the job's ``_Halt`` when the
    caller goes on after the fetch (``lookup``)."""
    from cn_tool.utils.api import bound_infoblox_workers
    from cn_tool.utils.network_views import _items_of, merge_view_results, request_in_views

    networks = networks or {}
    total = len(addresses) + sum(len(held) for held in networks.values())
    fetched = Fetched(asked=total)
    halt = halt or _Halt(control.stop, clock, budget)
    if not total:
        return fetched
    inner = halt.control()
    done, down = 0, 0
    limit = max(1, len(views))
    addresses = list(addresses)
    job = names_networks.Job(request, known, oversized, NETWORK_REQUESTS_MAX,
                             {address for held in networks.values() for address in held})

    def said():
        if control.counted_progress is not None:
            control.counted_progress('looking up names', done, total)

    def note(result):
        """Every answer of the job: a refused login ends it, and so do ``breaker`` failures in a row that say the grid
        cannot be reached."""
        nonlocal down
        if not result.failed:
            down = 0
            return
        if result.status_code == 401:
            halt.end('refused')
        down = down + 1 if result.status in _UNREACHABLE else 0
        if down >= breaker:
            halt.end('breaker')

    def oldest(address):
        return ages.get(address, float('-inf'))

    def settled(count):
        nonlocal done, walked
        done, walked = done + count, walked + count
        said()

    walked = 0
    held = [address for target in networks.values() for address in target]
    if held:
        found = names_networks.answer(ctx, sorted(held, key=oldest) if ages is not None else held, views, inner, job,
                                      target_of={address: cidr for cidr, target in networks.items()
                                                 for address in target}, note=note, settled=settled)
        for address, items in found.items.items():
            fetched.entries[address] = dict(at=now(), records=records_of(items, limit))
        if found.slow and halt.ended() == 'budget':  # lists that no job's time could read: one by one from now on
            job.cut_short.extend(found.slow)
        fetched.failed.extend(found.failed)
        settled_by_lists = len(found.items) + len(found.failed) + len(found.cut) + len(found.left)
        queue = addresses + found.loose
        if ages is not None:
            queue.sort(key=oldest)  # a refresh: the oldest answers first, whether single or left by the networks
        loose, addresses = set(found.loose), queue[:per_address]
        fetched.deferred += len(found.cut) + len(queue) - len(addresses)
        fetched.after += sum(1 for address in addresses if address in loose)
        moved = settled_by_lists - walked + len(queue) - len(addresses)
        if moved:
            done += moved
            said()
    fetched.oversized, fetched.listed, fetched.network_requests = list(job.cut_short), job.listed, job.requests
    workers = bound_infoblox_workers(ctx, max(1, len(addresses)))
    with ControlledExecutor(inner, workers) as pool:
        def ask(address):
            inner.checkpoint()
            uri = (NAMES_URI_V6 if ':' in address else NAMES_URI).format(ip=address)
            # The pool checks the halt before each per-view request: a view not yet sent when the time is up is not sent.
            answer = request_in_views(ctx, {address: uri}, views, request_fn=request, executor=pool)
            return merge_view_results([result for _, result in answer[address]])
        for address, result in controlled_map(ask, addresses, inner, workers):
            done += 1
            note(result)
            if result.failed:
                fetched.failed.append(address)
            else:
                records = records_of(_items_of(result), limit) if result.ok else []
                fetched.entries[address] = dict(at=now(), records=records)
            if done % PROGRESS_EVERY == 0 or done == total:
                said()
    fetched.ended = halt.ended()
    if fetched.ended == 'budget' and len(fetched.entries) + len(fetched.failed) + fetched.deferred == total:
        fetched.ended = 'done'  # the time ran out after the last answer: nothing this job would ask was left unasked
    return fetched


@dataclass
class Plan:
    """What one names job will ask, decided before anything is sent (``plan``)."""
    names_for: str
    wanted: list = field(default_factory=list)  # the addresses to ask Infoblox for, one by one
    networks: dict = field(default_factory=dict)  # and those asked by network: {cidr: [addresses]}
    served: dict = field(default_factory=dict)  # what the cache answers at once (public entries)
    scope: list = field(default_factory=list)  # every address of the job, for the descriptions still unknown
    later: int = 0  # addresses left for another job
    gone: bool = False  # the Monitor it was asked for is not the worker's: nothing is asked
    refresh: bool = False  # every address is asked again, the oldest answers first (``_oldest_first``)

    def idle(self, cache=None, describing=False):
        """Whether the job has nothing to ask Infoblox: it then ends without a sign-in."""
        return self.gone or (not self.wanted and not self.networks
                             and not (describing and cache is not None and cache.pending(self.scope, 1)))

    def result(self, ended=None):
        """The result of a job that asked nothing."""
        ended = ended or ('gone' if self.gone else 'done')
        return dict(names_for=self.names_for, entries={} if self.gone else dict(self.served), failed=[], ended=ended,
                    remaining=self.later + (self.asking() if ended != 'done' else 0))

    def asking(self):
        """How many addresses the job asks Infoblox about."""
        return len(self.wanted) + sum(len(held) for held in self.networks.values())


def plan(payload, cache, live=None, history=None, *, monitor_snapshot=None):
    """Decide what the job of ``payload`` (a ``names`` lookup command) asks, from the cache and, for a Monitor, from
    the latest round of the Monitor named by ``payload['for_job']`` (``live``: the worker's ``MonitorLiveCache``).

    For a saved round (``names_for`` 'history', ledger D-202) ``history(round_id)`` reads the round of
    ``payload['for_round']`` from the history file: ``(pairs, targets)`` as ``PingStore.round_addresses`` gives them,
    or None when it is gone (the job then asks nothing). It is chosen as a Monitor's round is.

    A Ping's addresses are ``payload['inputs']``, in the order they are wanted, and its target networks
    ``payload['networks']``. A Monitor's are its round's, those that answered first, and its run's networks; when
    ``inputs`` are given, only those of them the round holds (never an address the Monitor did not probe). What the
    cache knows is answered from it unless ``payload['refresh']``. The rest is split by ``group``: by network where a
    target network holds enough of it, one by one otherwise (at most ``NAMES_MAX``); a refresh asks a target's
    addresses answered longest ago first, across the targets and the single addresses (``_oldest_first``)."""
    refresh, given = bool(payload.get('refresh')), distinct(payload.get('inputs') or (), COVER_MAX)
    if payload['names_for'] == 'history':
        found = history(payload['for_round']) if history is not None else None
        if found is None:
            return Plan('history', gone=True)
        pairs, targets = found
        candidates, over = choose(pairs, cache.known, refresh=refresh, limit=COVER_MAX)
        candidates = _oldest_first(candidates, cache) if refresh else candidates
        by_network, singles, later = group(candidates, networks_of(targets), oversized=cache.oversized)
        return Plan('history', singles, by_network, {}, distinct(text for text, _ in pairs), later + over,
                    refresh=refresh)
    if payload['names_for'] == 'monitor':
        rows, targets, _ = monitor_snapshot or monitor_round(live, payload.get('for_job'))
        if rows is None:
            return Plan('monitor', gone=True)
        pairs = monitor_pairs(rows)
        if given:
            only = set(given)
            pairs = [pair for pair in pairs if canonical(pair[0]) in only]
        candidates, over = choose(pairs, cache.known, refresh=refresh, limit=COVER_MAX)
        candidates = _oldest_first(candidates, cache) if refresh else candidates
        by_network, singles, later = group(candidates, targets, oversized=cache.oversized)
        return Plan('monitor', singles, by_network, {}, distinct(text for text, _ in pairs), later + over,
                    refresh=refresh)
    served = {} if refresh else cache.find(given)
    candidates = [address for address in given if address not in served]
    candidates = _oldest_first(candidates, cache) if refresh else candidates
    by_network, singles, later = group(candidates, payload.get('networks') or (), oversized=cache.oversized)
    return Plan('ping', singles, by_network, served, given, later, refresh=refresh)


def _oldest_first(addresses, cache):
    """``addresses`` in the order a refresh asks them: those the session has no answer for first, then those answered
    longest ago, each in the order given. Every address of a refresh is asked again, so a job that a cap or the time
    stops goes on, the next time, where it stopped: ``group`` keeps this order for the targets' addresses and for the
    single ones it cuts at ``NAMES_MAX``, and ``fetch`` walks the targets and asks one by one in it (``ages``)."""
    ages = cache.ages(addresses)
    return sorted(addresses, key=lambda address: ages.get(address, float('-inf')))


def lookup(ctx, scope, planned, control, cache, *, request=None, describe=None, clock=time.monotonic, now=time.time,
           budget=BUDGET_SECONDS):
    """One names job, after the sign-in (``scope`` is the lookup's ``ViewScope``): ask for ``planned.wanted`` and
    return the ``result`` of the job's event (``valid_result``).

    ``describe(ctx, refs, control)`` reads the descriptions: ``refs`` is ``{(address, view): [object references]}``
    for the records of this job's addresses whose description is not known, those an earlier job left unknown
    included; ``control`` stops when the job is stopped or its time is up and has ``remaining()`` (seconds). It
    answers ``{(address, view): text}``: a key left out has no description, and None for a key says its reading
    failed (it stays unknown and a later job asks again). It is called once, only by a job that ended ``done``, and
    inside the job's time budget; if it raises, the names are kept and the descriptions stay unknown."""
    started = clock()
    halt = _Halt(control.stop, clock, budget)
    control.checkpoint()
    views = (scope.requested,) if scope.requested else tuple(scope.all_views())
    ages = (cache.ages(planned.wanted + [address for held in planned.networks.values() for address in held])
            if planned.refresh else None)
    fetched = fetch(ctx, planned.wanted, views, control, networks=planned.networks, request=request, now=now,
                    halt=halt, known=cache.networks, oversized=cache.oversized, ages=ages)
    cache.update(fetched.entries)
    cache.oversized.update(fetched.oversized)
    touched, ended = list(fetched.entries), fetched.ended
    if describe is not None and ended == 'done' and not halt.is_set():
        asked = cache.pending(dict.fromkeys(list(fetched.entries) + planned.scope))
        if asked:
            try:
                changed = cache.set_comments(asked, describe(ctx, asked, halt.control()))
                touched += [address for address in changed if address not in fetched.entries]
            except OperationCancelled:
                pass
            except Exception:
                ctx.logger.warning('Infoblox names: the descriptions could not be read (%d records)', len(asked))
            if control.stop.is_set():
                ended = 'stopped'
    entries = {**planned.served, **cache.find(touched[:COVER_MAX])}
    missing = sum(1 for entry in fetched.entries.values() if not entry['records'])
    # With target networks, what finding the networks Infoblox holds cost, and how many addresses no list named.
    networks = (' (Infoblox networks: %d listed in %d requests; then one by one: %d)'
                % (fetched.listed, fetched.network_requests, fetched.after) if planned.networks else '')
    ctx.logger.info('Infoblox names: asked %d, answered %d (%d without a record), failed %d, from the cache %d, '
                    '%.1f s, ended: %s; by network: %d addresses in %d networks%s', planned.asking(),
                    len(fetched.entries), missing, len(fetched.failed), len(planned.served), clock() - started, ended,
                    planned.asking() - len(planned.wanted), len(planned.networks), networks)
    return dict(names_for=planned.names_for, entries=dict(list(entries.items())[:COVER_MAX]), failed=fetched.failed,
                ended=ended,
                remaining=planned.later + planned.asking() - len(fetched.entries) - len(fetched.failed))


def stopped_result(payload):
    """The result of a job that was stopped before it asked anything."""
    return dict(names_for=payload['names_for'], entries={}, failed=[], ended='stopped', remaining=0)


_MESSAGES = {
    'done': 'Infoblox names looked up.',
    'budget': 'Infoblox answered slowly: the lookup ended before every address was asked.',
    'breaker': 'Infoblox could not be reached.',
    'refused': 'Infoblox no longer accepts the login.',
    'stopped': 'Names lookup stopped.',
    'gone': 'That Monitor is no longer running here: its names were not looked up.',
}


ROUND_GONE = 'That round could not be read from the history: its names were not looked up.'


def classify(result):
    """The outcome of a names job in the shape every job's outcome has (``protocol.validate``). A page reads how the
    job ended from ``details['ended']`` (``ENDED``) and how many addresses are left from ``details['remaining']``."""
    entries, failed, ended = result['entries'], result['failed'], result['ended']
    found = sum(1 for entry in entries.values() if entry['records'])
    if ended == 'stopped':
        kind = 'stopped'
    elif ended in ('breaker', 'refused') and not entries:
        kind = 'lookup_error'
    elif failed or ended not in ('done', 'gone'):
        kind = 'partial'
    else:
        kind = 'matched' if found else 'no_match'
    message = _MESSAGES[ended] if ended != 'done' or not failed else 'Infoblox names looked up; some addresses failed.'
    if ended == 'gone' and result['names_for'] == 'history':
        message = ROUND_GONE
    return dict(kind=kind, message=message, matched_count=found, invalid_count=0, resolution_error_count=len(failed),
                miss_count=len(entries) - found, warning_count=0, stopped=ended == 'stopped',
                details=dict(ended=ended, remaining=result['remaining']))


def _text(value, limit=TEXT_MAX):
    return isinstance(value, str) and len(value) <= limit


def valid_result(result):
    """Whether ``result`` is a names job's result as it may cross the pipe: bounded, and text only (a description
    may be None: not known)."""
    from .names_views import CACHE_VIEWS_MAX, valid_view

    if (not isinstance(result, dict) or set(result) - {'view', 'evicted', 'switched', 'defaulted'} !=
            {'names_for', 'entries', 'failed', 'ended', 'remaining'}
            or (result.get('view') is not None and not valid_view(result['view']))
            or type(result.get('switched', False)) is not bool
            or type(result.get('defaulted', False)) is not bool
            or (result.get('defaulted') and 'view' not in result)
            or not isinstance(result.get('evicted', []), list) or len(result.get('evicted', [])) > CACHE_VIEWS_MAX
            or not all(key is None or valid_view(key) for key in result.get('evicted', []))
            or result['names_for'] not in FOR or result['ended'] not in ENDED
            or type(result['remaining']) is not int or result['remaining'] < 0
            or not isinstance(result['entries'], dict) or len(result['entries']) > COVER_MAX
            or not isinstance(result['failed'], list) or len(result['failed']) > COVER_MAX
            or not all(_text(address, ADDRESS_MAX) for address in result['failed'])):
        return False
    for address, entry in result['entries'].items():
        if (not _text(address, ADDRESS_MAX) or not isinstance(entry, dict) or set(entry) != {'at', 'records'}
                or type(entry['at']) not in (int, float) or not 0 <= entry['at'] < float('inf')
                or not isinstance(entry['records'], list) or len(entry['records']) > RECORDS_MAX
                or any(not isinstance(record, dict) or set(record) != set(_PUBLIC)
                       or not all(_text(record[key]) for key in ('view', 'name', 'status'))
                       or not (record['comment'] is None or _text(record['comment']))
                       for record in entry['records'])):
            return False
    return True
