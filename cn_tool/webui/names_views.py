"""View choices and the per-view caches for Infoblox names."""
from collections import OrderedDict
from threading import Lock

from cn_tool.utils.network_views import (ViewScope, configured_view, default_names_view,
                                         valid_names_view as valid_view)

from . import names_lookup

VIEWS_MAX = 512
CACHE_VIEWS_MAX = 4
CONFIGURED = object()
_UNPROTECTED = object()
NAMES_DEFAULT = object()
LIST_VIEWS = object()


def context(scope, ctx):
    """Network views already read for sign-in, without another request."""
    grid = getattr(scope, 'discovered_views', None)
    configured = configured_view(ctx)
    default = configured or (default_names_view(grid) if grid else '')
    result = {} if grid is None or grid.error else {
        'views': [name for name in dict.fromkeys(grid.names) if name and valid_view(name)][:VIEWS_MAX],
    }
    if grid is not None or default:
        result['default_view'] = default if default and valid_view(default) else None
    return result


def options(snapshot, stored=None):
    """Keys and labels for the names picker. A sole usable view can be shown as text."""
    listed = (snapshot.network_views or ())[:VIEWS_MAX]
    default = snapshot.configured_view or snapshot.default_view
    if len(listed) == 1 and default in (None, '', listed[0]) and stored in (None, listed[0]):
        return []
    choices = [('default', f'Default: {default}' if default else 'Default view')]
    explicit = dict.fromkeys(name for name in listed if name != default)
    if stored:
        explicit[stored] = None
    choices.extend((f'view:{name}', name) for name in explicit)
    choices.append(('all', 'All network views'))
    return choices


def payload_view(key):
    """The names lookup payload value: None for implicit default, empty for all."""
    if key in (None, 'default'):
        return None
    if key == 'all':
        return ''
    return key.removeprefix('view:')


def view_arg(payload):
    kind = payload['lookup_type']
    if kind == 'views':
        return LIST_VIEWS
    if kind == 'names':
        return payload.get('view', NAMES_DEFAULT)
    return CONFIGURED


class Caches:
    """Keep separate caches because a miss in one view says nothing about another.

    Only a names result changes view recency. The worker sends its eviction decisions
    to the controller because private object references count toward the worker's limit.
    """

    def __init__(self, byte_limit=names_lookup.CACHE_BYTES_MAX):
        self._limit = byte_limit
        self._lock = Lock()
        self._views = OrderedDict()
        self._empty = names_lookup.NamesCache()
        self.default = None
        self.listed = ()

    def peek(self, view):
        """Read a cache without allocating it or changing its recency."""
        with self._lock:
            return self._views.get(view, self._empty)

    def of(self, view):
        """The writable cache for the actual view a job searches."""
        with self._lock:
            if view not in self._views:
                self._views[view] = names_lookup.NamesCache()
            return self._views[view]

    def settle(self, view, *, protected=_UNPROTECTED):
        """Evict least recent views while preserving the completed job and live Monitor."""
        evicted = []
        with self._lock:
            self._views.move_to_end(view)
            while len(self._views) > CACHE_VIEWS_MAX or sum(c.size for c in self._views.values()) > self._limit:
                for key in self._views:
                    if key != view and key != protected:
                        break
                else:
                    break
                self._views.pop(key).clear()
                evicted.append(key)
        return evicted

    def accept(self, view, entries, evicted):
        self.of(view).update(entries)
        with self._lock:
            for key in evicted:
                removed = self._views.pop(key, None)
                if removed is not None:
                    removed.clear()

    def clear(self):
        with self._lock:
            for cache in self._views.values():
                cache.clear()
            self._views.clear()
            self.default = None
            self.listed = ()


def publish(scope, ctx, caches):
    metadata = context(scope, ctx)
    if 'views' in metadata:
        caches.listed = tuple(metadata['views'])
    if 'default_view' in metadata:
        caches.default = metadata['default_view']
    return metadata


def available_outcome(caches, *, stopped=False):
    return dict(kind='stopped' if stopped else 'matched' if caches.listed else 'lookup_error',
                message=('Listing network views was stopped.' if stopped else
                         'Network views listed.' if caches.listed else 'Network views could not be listed.'),
                matched_count=len(caches.listed) if not stopped else 0, invalid_count=0,
                resolution_error_count=0, miss_count=0, warning_count=0, stopped=stopped, details={})


def _record_late(ctx, live):
    """After the run thread closes history, finish its first lookup if still unrecorded."""
    from .names_history import record_late

    if not live.recorded.from_first:
        return
    with live.lock:
        run_id, rows = live.run_id, live.rows
        rounds = live.update['current_rounds']
    by_host = {host: {'Address': address} for host, address, _, _ in rows}
    record_late(ctx, run_id, list(by_host), by_host, live.recorded, rounds=rounds)


def close_monitor_names(ctx, live):
    """Hand off the final names write once the run's own writer has closed."""
    with live.names_lock:
        live.names_closed = True
        _record_late(ctx, live)


class NamesJob:
    """Plan and settle a lookup in the cache of the view actually searched."""

    def __init__(self, payload, caches, monitor, history):
        self.payload, self.caches, self.monitor, self.history = payload, caches, monitor, history
        self.live = monitor.cache
        self.round = names_lookup.monitor_round(self.live, payload.get('for_job'))
        self.from_first = self.round[2] == 1
        self.defaulted = 'view' not in payload
        self.view = payload.get('view', caches.default)
        self.cache = caches.peek(self.view)
        self.planned = self.plan()

    def plan(self):
        return names_lookup.plan(self.payload, self.cache, history=self.history, monitor_snapshot=self.round)

    def idle(self):
        return self.planned.idle(self.cache, describing=True)

    def _banner(self, ctx):
        if self.view is None:
            return 'Infoblox default network view'
        if not self.view:
            return 'All network views'
        source = ('chosen on this page' if not self.defaulted else '[api] network_view'
                  if configured_view(ctx) else "Infoblox's default view")
        return ViewScope(ctx, self.view, source).banner()

    def run(self, ctx, scope, control, reader, refused):
        view = getattr(scope, 'names_view', scope.requested)
        cache = self.caches.of(view)
        if view != self.view:
            self.view, self.cache = view, cache
            self.planned = self.plan()
        self.cache = cache
        result = names_lookup.lookup(ctx, scope, self.planned, control, cache, describe=reader)
        rejected = refused.is_set() or result['ended'] == 'refused'
        if self.defaulted and not rejected:
            self.caches.default = view
            result['defaulted'] = True
        return self.finish(ctx, result, reader=reader, refused=rejected)

    def finish(self, ctx, result=None, *, reader=None, refused=False):
        if result is None:
            result = self.planned.result()
            if (not self.planned.gone and self.planned.names_for == 'monitor'
                    and self.live.recorded.names is not self.cache):
                addresses = self.planned.scope[:names_lookup.COVER_MAX]
                result['entries'] = self.cache.view(addresses)
        if result['ended'] == 'gone':
            return result, names_lookup.classify(result)
        active = self.monitor.cache
        self.cache = self.caches.of(self.view)
        live = self.live
        switched = False
        if (not refused and result['ended'] != 'refused' and live is not None
                and self.payload.get('for_job') == live.job_id):
            with live.names_lock:
                if self.view is not None or live.recorded.view is None:
                    live.recorded.switch(self.cache, self.view, from_first=self.from_first,
                                         first_addresses=self.planned.scope if self.from_first else ())
                    switched = live is self.monitor.cache
                    if live.names_closed:
                        _record_late(ctx, live)
        protected = (active.recorded.view if self.monitor.job and active and active.recorded.names is not None
                     else _UNPROTECTED)
        result['evicted'] = self.caches.settle(self.view, protected=protected)
        result.update(view=self.view, switched=switched)
        outcome = names_lookup.classify(result)
        if reader is not None:
            outcome = reader.note(outcome)
        outcome['details']['scope'] = self._banner(ctx)
        outcome['details']['no_records_hint'] = bool(
            self.defaulted and self.view and len(self.caches.listed) > 1 and outcome['kind'] == 'no_match'
            and result['entries'] and not any(entry['records']
                for entry in self.cache.view(self.planned.scope[:names_lookup.COVER_MAX]).values())
        )
        return result, outcome
