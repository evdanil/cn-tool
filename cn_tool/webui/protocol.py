"""Strict JSON envelopes on the private worker pipe."""
import json
import math
import re

from . import names_lookup, names_views
from .config_marks import valid_spans

FIELDS = {
    'delete_report': {'request_id'},
    'report_delete_result': {'request_id', 'status', 'message', 'report_state'},
    'initialize': {'config_file'}, 'reload_config': {'config_file'}, 'reload_result': {'status', 'message'}, 'credentials_reply': {'request_id', 'reply', 'remember'}, 'forget_credentials': set(),
    # 'names_for', 'for_job' and 'refresh' belong to a `names` lookup (R4-08): whose addresses, the Monitor's job they
    # are read from, and whether the cache is passed by.
    # 'networks': the target networks of the Ping the addresses are of (a Monitor's are read in the worker).
    # 'for_round': the saved round whose current names a `history` names lookup asks (D-202; read in the worker).
    'lookup': {'inputs', 'lookup_type', 'tcp_ports', 'interval_seconds', 'duration_seconds', 'names_for', 'for_job',
               'refresh', 'networks', 'for_round', 'view'}, 'cancel': set(), 'snapshot_report': {'request_id'}, 'shutdown': {'interrupted'},
    'ready': {'scope', 'username', 'report_warning', 'report_state', 'infoblox_configured', 'config_found', 'omnibox',
              'site_code_pattern', 'network_view', 'monitor_names'}, 'setup_required': {'message', 'code'},
    # 'tries_left': the password is checked at once (lookup_scope) and the worker then says credentials_checked or
    # asks again; how many passwords the lookup still takes, this one included. 'refused': the last one was refused.
    'credentials_required': {'request_id', 'account', 'username', 'need_username', 'need_password', 'message', 'store_supported',
                             'refused', 'tries_left'},
    'credentials_checked': set(),  # the login typed for this lookup was used and not refused
    'credential_store_state': {'account', 'username', 'status', 'message', 'pending'},
    'saved_login_restored': set(),
    'demob_lookup': {'site'}, 'demob_confirm': {'token'}, 'demob_decline': set(),
    'demob_preview': {'site', 'status', 'message', 'notices', 'row_count', 'token'},
    'demob_page': {'token', 'offset', 'limit', 'query_id'},
    'demob_page_result': {'query_id', 'offset', 'rows', 'total', 'next_offset', 'status'},
    'config_search_page': {'job_id', 'offset', 'limit', 'query_id'},
    'config_search_page_result': {'job_id', 'offset', 'rows', 'total', 'next_offset', 'status', 'query_id'},
    'monitor_delete': {'action', 'run_id', 'request_id', 'query_id', 'ids'},
    'monitor_delete_result': {'query_id', 'status', 'warning'},
    'monitor_history': {'kind', 'parent', 'cursor', 'limit', 'query_id', 'sort', 'descending', 'group', 'filter_field', 'filter_text',
                        'since', 'until', 'names', 'names_view'},
    'monitor_history_result': {'items', 'next_cursor', 'error', 'query_id', 'counts', 'total', 'summary', 'series', 'names'},
    'monitor_coverage_export': {'request_id', 'parent'},
    'monitor_live_page': {'job_id', 'run_id', 'revision', 'offset', 'limit', 'query_id', 'sort', 'descending', 'group', 'filter_field', 'filter_text', 'filter_exact', 'names'},
    'monitor_live_page_result': {'job_id', 'run_id', 'revision', 'offset', 'rows', 'next_offset', 'status', 'current_revision', 'query_id', 'total', 'counts', 'names'},
    'monitor_live_map': {'job_id', 'run_id', 'revision', 'show', 'query_id'},
    'monitor_live_map_result': {'job_id', 'run_id', 'revision', 'show', 'query_id', 'status', 'current_revision', 'map'},
    'monitor_live_host': {'job_id', 'run_id', 'revision', 'block', 'cell', 'query_id'},
    'monitor_live_host_result': {'job_id', 'run_id', 'revision', 'block', 'cell', 'query_id', 'status', 'current_revision', 'host'},
    # The change feed (plan 7.4): the entries after sequence number ``after``, oldest first; ``last_seq`` the newest.
    'monitor_live_changes': {'job_id', 'run_id', 'after', 'limit', 'query_id'},
    'monitor_live_changes_result': {'job_id', 'run_id', 'after', 'query_id', 'status', 'entries', 'last_seq'},
    'monitor_update': {'lookup_type', 'run_id', 'revision', 'stage', 'completed', 'total', 'current_rounds', 'earlier_rounds', 'skipped_slots', 'history_error',
                       'round_at', 'next_at', 'hosts', 'changes_seq'},
    'progress': {'stage', 'lookup_type', 'completed', 'total'},
    'partial_result': {'lookup_type', 'rows', 'completed', 'total'},
    'result': {'result', 'outcome', 'lookup_type'}, 'report_state': {'state', 'lookup_type'},
    'lookup_context': {'lookup_type', 'username', 'scope', 'views', 'default_view'},
    'error': {'message', 'lookup_type', 'sign_in_again'}, 'report_snapshot': {'request_id', 'path', 'error', 'filename'}, 'closed': set(),
    # Check setup (R4-09): the checks of cn doctor, run by the worker in the one-shot slot (doctor.valid).
    'doctor': {'request_id'}, 'doctor_result': {'request_id', 'status', 'message', 'checks'},
}
_PAGE_OPTIONS = {'sort_by', 'descending', 'filter_by', 'filter_text'}
# The columns of a configuration match a page may sort or filter by (``config_pages.COLUMN_INDEX`` indexes the row).
CONFIG_COLUMNS = ('device', 'line', 'configuration', 'search', 'file')
# The rows of one configuration or site-network page: the web "All" page size (table_export.MAX_PAGE_ROWS).
PAGE_ROWS_MAX = 1024
# The rows of one live Monitor page: the web "All" page size (table_export.MAX_PAGE_ROWS).
LIVE_PAGE_MAX = 1024
LIVE_NAMES = ('name', 'description')  # the two fields a live row gains for a query with ``names`` (R4-08d); it sorts by them too
LIVE_NAME_MAX = 1024  # characters of one of them (names_text.CELL_MAX)
LIVE_FILTERS = ('host', 'address', 'result', 'tcp')  # the live table's columns; 'any' filters by all of them
# A Ping's partial result: the rows of one batch, at most the largest [ping] parallel_probes
# (``config.MAX_PING_PARALLEL_PROBES``), and the most rows the controller keeps for a running Ping
# (``bulk_ping.MAX_PING_HOSTS``, 65,534, and one for an IPv6 /112, which has 65,535 hosts). One event carries at most
# PARTIAL_BYTES_MAX bytes of rows: ``ping_partial.sender`` splits a batch whose rows are more.
PARTIAL_BATCH_MAX = 1024
PING_ROWS_MAX = 65536
PARTIAL_BYTES_MAX = 512 * 1024
# A row count does not bound memory: each value of a partial row is at most PARTIAL_VALUE_MAX characters (a column name
# PARTIAL_KEY_MAX) and the controller keeps at most PING_PARTIAL_BYTES_MAX bytes of them for a running Ping.
PARTIAL_VALUE_MAX = 8192
PARTIAL_KEY_MAX = 128
PING_PARTIAL_BYTES_MAX = 32 * 1024 * 1024
# The Map view (monitor_map.CAP_CELLS and CAP_NAMES): the cells one answer may draw, and the grid's characters.
MAP_CELLS_MAX = 65536
MAP_NAMES_MAX = 2048
MAP_CHARS = frozenset('!RTxUE?. ')
# How many passwords one lookup takes from the sign-in dialog (lookup_scope.ensure_lookup_scope). Each one that this
# session has not seen refused is a real sign-in at Infoblox, and repeated refusals can lock an account.
SIGN_IN_TRIES = 3
# A time on the wire is seconds since the epoch, and 0 means none. The bound is 9999-12-31T23:59:59Z, the last second
# a datetime can show, so a page formats whatever passed here.
MOMENT_MAX = 253402300799
# The Monitor's change feed (monitor_changes.ChangeFeed): the entries it keeps, the most one answer carries, and the
# largest sequence number (a JavaScript number counts exactly up to it).
CHANGES_KEPT = 200
CHANGES_PAGE_MAX = 50
SEQ_MAX = 2 ** 53 - 1
_CHANGE_FIELDS = frozenset(('seq', 'at', 'round', 'host', 'address', 'before', 'after', 'block', 'cell'))
for _kind in ('demob_page', 'demob_page_result', 'config_search_page', 'config_search_page_result'):
    FIELDS[_kind] |= _PAGE_OPTIONS
FIELDS['demob_page_result'] |= {'columns', 'overall_total'}
FIELDS['config_search_page_result'] |= {'overall_total', 'device_counts'}
SERIES_KINDS = ('days', 'day_runs', 'timeline')  # ping_series.KINDS (a test holds the two together)
COMMANDS = frozenset(('delete_report', 'initialize', 'reload_config', 'credentials_reply', 'lookup', 'cancel', 'snapshot_report', 'shutdown', 'forget_credentials', 'monitor_live_page', 'monitor_live_map', 'monitor_live_host', 'monitor_live_changes', 'monitor_history', 'monitor_coverage_export', 'monitor_delete', 'config_search_page', 'demob_lookup', 'demob_confirm', 'demob_decline', 'demob_page', 'doctor'))


def _short_text(value, limit):
    return isinstance(value, str) and len(value) <= limit


def _valid_marks(block, count):
    return (_short_text(block['chars'], count) and len(block['chars']) == count and set(block['chars']) <= MAP_CHARS and
            all(isinstance(block[key], list) and len(block[key]) <= count and
                all(type(at) is int and 0 <= at < count for at in block[key]) for key in ('changed', 'partial')))


def _valid_live_map(answer):
    """The Map view's answer: per block its characters and marks, or its counter line."""
    if (not isinstance(answer, dict) or set(answer) != {'summary', 'hosts', 'blocks'} or
            not _short_text(answer['summary'], 512) or type(answer['hosts']) is not int or answer['hosts'] < 0 or
            not isinstance(answer['blocks'], list) or len(answer['blocks']) > MAP_CELLS_MAX):
        return False
    cells = 0
    for block in answer['blocks']:
        if not isinstance(block, dict) or not _short_text(block.get('title'), 128):
            return False
        kind = block.get('kind')
        if kind == 'compact':
            if (set(block) != {'kind', 'title', 'text', 'can_show'} or not _short_text(block['text'], 512) or
                    type(block['can_show']) is not bool):
                return False
        elif kind == 'subnet':
            if (set(block) != {'kind', 'title', 'network', 'chars', 'changed', 'partial'} or
                    not _short_text(block['network'], 64) or not isinstance(block['chars'], str) or
                    not _valid_marks(block, len(block['chars']))):
                return False
            cells += len(block['chars'])
        elif kind == 'hosts':
            if (set(block) != {'kind', 'title', 'names', 'chars', 'changed', 'partial'} or
                    not isinstance(block['names'], list) or len(block['names']) > MAP_NAMES_MAX or
                    not all(_short_text(name, 255) for name in block['names']) or
                    not _valid_marks(block, len(block['names']))):
                return False
        else:
            return False
        if cells > MAP_CELLS_MAX:
            return False
    return True


def _valid_live_host(answer):
    """The Map view's answer for one cell."""
    def moment(value):
        return value is None or (type(value) in (int, float) and value == value and abs(value) != float('inf'))
    return (isinstance(answer, dict) and
            set(answer) == {'host', 'target', 'address', 'char', 'result', 'tcp', 'first_seen', 'last_seen', 'since',
                            'seen_rounds', 'rounds', 'changed', 'partial'} and
            all(type(answer[key]) is bool for key in ('host', 'changed', 'partial')) and
            all(_short_text(answer[key], 255) for key in ('target', 'address', 'result')) and
            isinstance(answer['char'], str) and len(answer['char']) == 1 and answer['char'] in MAP_CHARS and
            all(moment(answer[key]) for key in ('first_seen', 'last_seen', 'since')) and
            all(type(answer[key]) is int and answer[key] >= 0 for key in ('seen_rounds', 'rounds')) and
            isinstance(answer['tcp'], list) and len(answer['tcp']) <= 5 and
            all(isinstance(item, dict) and set(item) == {'port', 'result'} and type(item['port']) is int and
                1 <= item['port'] <= 65535 and _short_text(item['result'], 64) for item in answer['tcp']))


def _valid_moment(value):
    """``round_at`` and ``next_at`` of a Monitor update: a finite number from 0 (none) to ``MOMENT_MAX``."""
    return type(value) in (int, float) and 0 <= value <= MOMENT_MAX  # a NaN fails both comparisons


def _seq(value, low=0):
    return type(value) is int and low <= value <= SEQ_MAX


def valid_change(entry, after, last_seq):
    """One entry of the change feed: a host whose seen state a complete round changed, from ``before`` to ``after``
    (``ping_grid``'s characters), at its place in the Map (``block`` and ``cell``, or neither)."""
    return (isinstance(entry, dict) and set(entry) == _CHANGE_FIELDS and _seq(entry['seq'], after + 1) and
            entry['seq'] <= last_seq and _valid_moment(entry['at']) and _seq(entry['round'], 1) and
            _short_text(entry['host'], 255) and bool(entry['host']) and _short_text(entry['address'], 255) and
            all(isinstance(entry[key], str) and len(entry[key]) == 1 and entry[key] in MAP_CHARS
                for key in ('before', 'after')) and
            ((entry['block'] is None and entry['cell'] is None) or
             all(type(entry[key]) is int and 0 <= entry[key] < MAP_CELLS_MAX for key in ('block', 'cell'))))


def _valid_live_names(found):
    """The ``names`` object of a ready live page: how many distinct addresses the round has, how many of them were
    looked up, how many of those have a description and how many wait for theirs, and when the oldest answer was
    given (seconds since the epoch; None when nothing is known); ``version`` is the state of the worker's names
    the page was joined with (pages of one export must agree on it)."""
    counts = ('addresses', 'known', 'described', 'pending', 'version')
    if not isinstance(found, dict) or set(found) != {*counts, 'oldest'}:
        return False
    if any(type(found[key]) is not int or found[key] < 0 for key in counts):
        return False
    oldest = found['oldest']
    return (found['known'] <= found['addresses'] and found['described'] <= found['known']
            and found['pending'] <= found['known']
            and (oldest is None or (type(oldest) in (int, float) and math.isfinite(oldest) and oldest >= 0)))


def _validate_changes(kind, message, payload):
    if message['job_id'] is not None or set(payload) != FIELDS[kind]:
        raise ValueError('Invalid change feed envelope')
    if any(not isinstance(payload[k], str) or not payload[k] or len(payload[k]) > 128 or
               not payload[k].isascii() or not payload[k].isprintable() for k in ('job_id', 'run_id', 'query_id')):
        raise ValueError('Invalid change feed identifier')
    if not _seq(payload['after']):
        raise ValueError('Invalid change feed position')
    if kind == 'monitor_live_changes':
        if type(payload['limit']) is not int or not 1 <= payload['limit'] <= CHANGES_PAGE_MAX:
            raise ValueError('Invalid change feed limit')
        return
    entries, last_seq = payload['entries'], payload['last_seq']
    if (payload['status'] not in ('ready', 'unavailable') or not _seq(last_seq) or not isinstance(entries, list) or
            len(entries) > CHANGES_PAGE_MAX or
            (payload['status'] == 'unavailable' and (entries or last_seq))):
        raise ValueError('Invalid change feed result')
    previous = payload['after']
    for entry in entries:
        if not valid_change(entry, previous, last_seq):
            raise ValueError('Invalid change feed entry')
        previous = entry['seq']  # oldest first, each once


def envelope(session_id, job_id, kind, payload):
    return dict(version=1, session_id=session_id, job_id=job_id, kind=kind, payload=payload)


def _valid_page_options(payload, *, dynamic=False):
    if not _PAGE_OPTIONS <= set(payload):
        return False
    keys = (payload['sort_by'], payload['filter_by'])
    def valid(key):
        return key is None or (type(key) is str and 0 < len(key) <= 1024 and
                               (dynamic or key in CONFIG_COLUMNS))
    # ``filter_by`` None with a text is the quick filter over every column; a column narrows it to that one.
    return (all(valid(key) for key in keys) and type(payload['descending']) is bool and
            type(payload['filter_text']) is str and len(payload['filter_text']) <= 256)


def _valid_page_progress(payload):
    offset, rows, total, following = (payload[k] for k in ('offset', 'rows', 'total', 'next_offset'))
    end = offset + len(rows)
    return (offset <= total and end <= total and
            (following is None and end == total or following == end and offset < end < total))



# What a sorted page of saved targets adds to each one (ledger D-201): every one None when unknown.
REQUEST_EXTRAS = {'description', 'rounds', 'last_round', 'answered', 'quiet', 'unseen'}
DESCRIPTION_MAX = 1024  # ping_store.DESCRIPTION_MAX


def valid_monitor_request_summary(item):
    fields = {'id', 'key', 'targets_preview', 'ports_preview', 'target_count', 'port_count', 'host_count'}
    if not isinstance(item, dict) or set(item) not in (fields, fields | REQUEST_EXTRAS):
        return False
    if REQUEST_EXTRAS <= set(item) and not (
            (item['description'] is None or isinstance(item['description'], str) and
             0 < len(item['description']) <= DESCRIPTION_MAX) and
            (item['last_round'] is None or type(item['last_round']) in (int, float) and math.isfinite(item['last_round'])) and
            all(item[name] is None or type(item[name]) is int and 0 <= item[name] <= 2**63 - 1
                for name in ('rounds', 'answered', 'quiet', 'unseen'))):
        return False
    return (type(item['id']) is int and 1 <= item['id'] <= 2**63 - 1 and
            isinstance(item['key'], str) and len(item['key']) <= 64 and
            isinstance(item['targets_preview'], list) and len(item['targets_preview']) <= 3 and
            all(isinstance(target, str) and len(target) <= 80 for target in item['targets_preview']) and
            isinstance(item['ports_preview'], list) and len(item['ports_preview']) <= 3 and
            all(type(port) is int and 1 <= port <= 65535 for port in item['ports_preview']) and
            all(value is None or type(value) is int and 0 <= value <= 2**63 - 1
                for value in (item['target_count'], item['port_count'], item['host_count'])) and
            (item['target_count'] is None or item['target_count'] >= len(item['targets_preview'])) and
            (item['port_count'] is None or item['port_count'] >= len(item['ports_preview'])))


def _valid_coverage_summary(summary):
    """``rounds`` read, ``since`` (the oldest round's start, or None) and the silent subnets, at most 64."""
    from cn_tool.utils.ping_coverage import PAGE_SILENT_SUBNETS
    if not isinstance(summary, dict) or set(summary) != {'rounds', 'since', 'silent_subnets'}:
        return False
    rounds, since, names = summary['rounds'], summary['since'], summary['silent_subnets']
    return (type(rounds) is int and 0 <= rounds <= 2**63 - 1 and
            (since is None or type(since) is int and -(2**63) <= since <= 2**63 - 1 or
             type(since) is float and math.isfinite(since)) and
            isinstance(names, list) and len(names) <= PAGE_SILENT_SUBNETS and
            all(isinstance(name, str) and len(name) <= 256 for name in names))


def valid_monitor_history_item(kind, item):
    """Validate one compact, kind-specific history DTO."""
    def integer(value, minimum=0):
        return type(value) is int and minimum <= value <= 2**63 - 1
    def number(value):
        return (type(value) is int and -(2**63) <= value <= 2**63 - 1 or
                type(value) is float and math.isfinite(value))
    def optional_number(value):
        return value is None or number(value)
    def text(value):
        return isinstance(value, str) and len(value) <= 8192
    if kind == 'requests':
        return valid_monitor_request_summary(item)
    if kind == 'saved_view':
        return isinstance(item, dict) and set(item) == {'view'} and names_views.valid_view(item['view'])
    if kind == 'template':
        if not isinstance(item, dict) or set(item) != {'targets', 'ports', 'interval', 'until', 'started'}:
            return False
        targets, ports = item['targets'], item['ports']
        if (not isinstance(targets, list) or not targets or not all(isinstance(t, str) and t.splitlines() == [t] for t in targets) or
                not isinstance(ports, list) or len(ports) > 5 or
                any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports)):
            return False
        return (len(json.dumps(targets, ensure_ascii=False, separators=(',', ':'))) <= 8192 and
                len(json.dumps(ports, ensure_ascii=False, separators=(',', ':'))) <= 8192 and
                (item['interval'] is None or integer(item['interval'], -(2**63))) and
                optional_number(item['until']) and number(item['started']))
    if not isinstance(item, dict):
        return False
    if kind in SERIES_KINDS:  # the runs of a saved target by day (ping_series)
        from cn_tool.utils.ping_series import valid_item
        return valid_item(kind, item)
    if kind == 'runs':
        fields = {'id', 'request_id', 'source', 'started', 'interval', 'until', 'host', 'pid', 'heartbeat',
                  'round_seconds', 'ended', 'status', 'rounds', 'owned'}
        if set(item) != fields:
            return False
        from cn_tool.utils.ping_history import _history_run_id
        run_id = item['id']
        return (_history_run_id(run_id) and
                integer(item['request_id'], 1) and (item['source'] is None or text(item['source'])) and
                number(item['started']) and optional_number(item['interval']) and optional_number(item['until']) and
                text(item['host']) and integer(item['pid']) and number(item['heartbeat']) and
                optional_number(item['round_seconds']) and optional_number(item['ended']) and
                item['status'] in ('running', 'lost', 'finished', 'stopped', 'failed') and integer(item['rounds']) and
                type(item['owned']) is bool)
    if kind == 'rounds':
        return (set(item) == {'id', 'started', 'answered'} and integer(item['id'], 1) and
                number(item['started']) and integer(item['answered']))
    if kind == 'hosts':  # with the Infoblox names of a saved round (D-202), its two more texts
        named = set(item) == {'index', 'host', 'observation', 'address', 'result', 'name', 'description'}
        if named and not (text(item['name']) and text(item['description'])):
            return False
        return ((named or set(item) == {'index', 'host', 'observation', 'address', 'result'}) and integer(item['index']) and
                text(item['host']) and item['observation'] in ('!', 'R', 'T', 'U', '.', 'E', '?', ' ') and
                (item['address'] is None or text(item['address'])) and
                (item['result'] is None or text(item['result'])))
    if kind == 'coverage':
        return (set(item) == {'index', 'host', 'status', 'first_seen', 'last_seen', 'answered', 'tested', 'failed',
                              'note'} and
                integer(item['index']) and text(item['host']) and
                item['status'] in ('Seen', 'Unseen', 'Not tested') and
                optional_number(item['first_seen']) and optional_number(item['last_seen']) and
                integer(item['answered']) and integer(item['tested']) and integer(item['failed']) and
                text(item['note']))
    return False

# ``state`` of a `report_state` event is free text to the protocol; the words the worker uses: off, idle, pending,
# saving, saved, failed, deleted, and `waiting` (R3-04): the job's report is due but another job holds the report gate;
# `saving` follows once it has the gate. A free gate never produces a `waiting`.
def _valid_report_state(report):
    fields = {'state', 'status', 'filename', 'message', 'available', 'saved_for_attempt'}
    return (isinstance(report, dict) and set(report) == fields
            and all(isinstance(report[key], str) for key in fields - {'available', 'saved_for_attempt'})
            and all(type(report[key]) is bool for key in {'available', 'saved_for_attempt'}))


def validate(message):
    if not isinstance(message, dict) or set(message) != {'version', 'session_id', 'job_id', 'kind', 'payload'}:
        raise ValueError('Invalid envelope')
    if type(message['version']) is not int or message['version'] != 1:
        raise ValueError('Unsupported protocol version')
    if not isinstance(message['session_id'], str) or not message['session_id']:
        raise ValueError('Invalid session ID')
    if message['job_id'] is not None and not isinstance(message['job_id'], str):
        raise ValueError('Invalid job ID')
    kind, payload = message['kind'], message['payload']
    if not isinstance(kind, str) or kind not in FIELDS or not isinstance(payload, dict) or set(payload) - FIELDS[kind]:
        raise ValueError('Invalid message kind or payload fields')
    if kind in {'delete_report', 'report_delete_result'}:
        if message['job_id'] is not None or set(payload) != FIELDS[kind]:
            raise ValueError('Invalid report deletion envelope')
        request_id = payload['request_id']
        if (not isinstance(request_id, str) or not 1 <= len(request_id) <= 128 or
                not request_id.isascii() or not request_id.isprintable()):
            raise ValueError('Invalid report deletion request ID')
        if kind == 'report_delete_result' and (
                payload['status'] not in ('deleted', 'missing', 'busy', 'failed', 'cancelled') or
                not isinstance(payload['message'], str) or len(payload['message']) > 512 or
                not _valid_report_state(payload['report_state'])):
            raise ValueError('Invalid report deletion result')
        return message
    if kind == 'reload_result':
        if (set(payload) != FIELDS[kind] or payload['status'] not in ('applied', 'refused', 'failed') or
                not isinstance(payload['message'], str) or len(payload['message']) > 512):
            raise ValueError('Invalid reload result')
        return message
    if kind in {'monitor_delete', 'monitor_delete_result'}:
        batch = kind == 'monitor_delete' and payload.get('action') in ('targets', 'runs', 'rounds')
        fields = FIELDS[kind] if batch else FIELDS[kind] - {'ids'}
        if message['job_id'] is not None or set(payload) != fields:
            raise ValueError('Invalid deletion envelope')
        query_id = payload['query_id']
        if (not isinstance(query_id, str) or not 1 <= len(query_id) <= 128 or
                not query_id.isascii() or not query_id.isprintable()):
            raise ValueError('Invalid deletion query ID')
        if kind == 'monitor_delete':
            from cn_tool.utils.ping_history import _history_int, _history_run_id
            from cn_tool.utils.ping_store import MAX_HISTORY_DELETE
            action, run_id, request_id = payload['action'], payload['run_id'], payload['request_id']
            if batch:
                ids = payload['ids']
                valid_id = _history_run_id if action == 'runs' else _history_int
                if action == 'targets':
                    parent_ok = run_id is None and request_id is None
                else:
                    parent_ok = _history_int(request_id) and (run_id is None if action == 'runs' else _history_run_id(run_id))
                valid = (parent_ok and isinstance(ids, list) and 1 <= len(ids) <= MAX_HISTORY_DELETE
                         and all(valid_id(value) for value in ids) and len(set(ids)) == len(ids))
            else:
                valid = ((action == 'run' and _history_run_id(run_id) and _history_int(request_id)) or
                         (action == 'all' and run_id is None and request_id is None))
            if not valid:
                raise ValueError('Invalid deletion scope')
        elif (payload['status'] not in ('deleted', 'missing', 'running', 'failed') or
              not isinstance(payload['warning'], str) or len(payload['warning']) > 512):
            raise ValueError('Invalid deletion result')
        return message
    if kind in {'doctor', 'doctor_result'}:
        from .doctor import valid as valid_doctor
        if message['job_id'] is not None or set(payload) != FIELDS[kind] or not valid_doctor(kind, payload):
            raise ValueError('Invalid check setup message')
        return message
    if kind == 'monitor_coverage_export':
        from cn_tool.utils.ping_history import _history_int
        request_id = payload.get('request_id')
        if (message['job_id'] is not None or set(payload) != FIELDS[kind] or not isinstance(request_id, str) or
                not 1 <= len(request_id) <= 128 or not request_id.isascii() or not request_id.isprintable() or
                not _history_int(payload['parent'])):
            raise ValueError('Invalid coverage export')
        return message
    if kind.startswith('demob_'):
        optional = (_PAGE_OPTIONS if kind == 'demob_page' else
                    _PAGE_OPTIONS | {'columns', 'overall_total'} if kind == 'demob_page_result' else set())
        base = FIELDS[kind] - optional
        sets = (base, base | _PAGE_OPTIONS) if kind == 'demob_page' else (
            (base, base | {'columns', 'overall_total'}, base | {'columns', 'overall_total'} | _PAGE_OPTIONS)
            if kind == 'demob_page_result' else (base,))
        if set(payload) not in sets:
            raise ValueError('Invalid demobilization payload')
        if 'sort_by' in payload and not _valid_page_options(payload, dynamic=True):
            raise ValueError('Invalid demobilization page options')
        if (kind in {'demob_lookup', 'demob_confirm', 'demob_preview'} and not message['job_id'] or
                kind in {'demob_decline', 'demob_page', 'demob_page_result'} and message['job_id'] is not None):
            raise ValueError('Invalid demobilization job')
        def identifier(value):
            return isinstance(value, str) and 0 < len(value) <= 128 and value.isascii() and value.isprintable()
        if kind == 'demob_lookup' and (type(payload['site']) is not str or len(payload['site']) > 1024):
            raise ValueError('Invalid site')
        if kind in {'demob_confirm', 'demob_page'} and not identifier(payload['token']):
            raise ValueError('Invalid token')
        if kind == 'demob_preview':
            if (type(payload['site']) is not str or len(payload['site']) > 1024 or
                    payload['status'] not in ('ok', 'partial_error', 'invalid', 'error', 'limit', 'cancelled') or
                    type(payload['message']) is not str or type(payload['notices']) is not list or
                    any(type(item) is not str for item in payload['notices']) or
                    type(payload['row_count']) is not int or not 0 <= payload['row_count'] <= 10000 or
                    (payload['token'] is not None and not identifier(payload['token']))):
                raise ValueError('Invalid preview')
        if kind in {'demob_page', 'demob_page_result'}:
            if not identifier(payload['query_id']) or type(payload['offset']) is not int or not 0 <= payload['offset'] <= 10000:
                raise ValueError('Invalid preview page')
            if kind == 'demob_page':
                if type(payload['limit']) is not int or not 1 <= payload['limit'] <= PAGE_ROWS_MAX:
                    raise ValueError('Invalid preview page limit')
            elif (payload['status'] not in ('ready', 'unavailable') or type(payload['rows']) is not list or
                  len(payload['rows']) > PAGE_ROWS_MAX or any(type(row) is not dict for row in payload['rows']) or
                  type(payload['total']) is not int or not 0 <= payload['total'] <= 10000 or
                  (payload['next_offset'] is not None and (type(payload['next_offset']) is not int or
                   not 0 <= payload['next_offset'] <= payload['total'])) or
                  (payload['status'] == 'unavailable' and (payload['rows'] or payload['total'] or payload['next_offset'] is not None))):
                raise ValueError('Invalid preview page result')
            if kind == 'demob_page_result' and 'columns' in payload:
                columns, overall = payload['columns'], payload['overall_total']
                if (type(columns) is not list or any(type(key) is not str or not 0 < len(key) <= 1024 for key in columns)
                        or len(columns) != len(set(columns)) or type(overall) is not int
                        or not payload['total'] <= overall <= 10000
                        or payload['status'] == 'unavailable' and (columns or overall)):
                    raise ValueError('Invalid preview metadata')
            if kind == 'demob_page_result' and payload['status'] == 'ready' and not _valid_page_progress(payload):
                raise ValueError('Invalid preview page progress')
        limit = 257 * 1024 if kind == 'demob_page_result' else 256 * 1024
        if len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')) > limit:
            raise ValueError('Demobilization message exceeds limit')
        return message
    if kind in {'config_search_page', 'config_search_page_result'}:
        optional = _PAGE_OPTIONS | ({'overall_total', 'device_counts'} if kind == 'config_search_page_result' else set())
        base = FIELDS[kind] - optional
        extra = set(payload) - base
        # The options come all together (with ``overall_total`` only beside them); ``device_counts`` stands alone.
        options = extra - {'device_counts'}
        if (message['job_id'] is not None or not base <= set(payload) or not extra <= optional or
                options not in (set(), _PAGE_OPTIONS, _PAGE_OPTIONS | {'overall_total'})):
            raise ValueError('Invalid configuration page envelope')
        if 'sort_by' in payload and not _valid_page_options(payload):
            raise ValueError('Invalid configuration page options')
        if any(not isinstance(payload[k], str) or not payload[k] or len(payload[k]) > 128 or
               not payload[k].isascii() or not payload[k].isprintable() for k in ('job_id', 'query_id')):
            raise ValueError('Invalid configuration page identifier')
        if type(payload['offset']) is not int or not 0 <= payload['offset'] <= 10000:
            raise ValueError('Invalid configuration page offset')
        if kind == 'config_search_page':
            if type(payload['limit']) is not int or not 1 <= payload['limit'] <= PAGE_ROWS_MAX:
                raise ValueError('Invalid configuration page limit')
        else:
            rows, total, position = payload['rows'], payload['total'], payload['next_offset']
            if (payload['status'] not in ('ready', 'unavailable') or type(total) is not int or
                    not 0 <= total <= 10000 or type(rows) is not list or len(rows) > PAGE_ROWS_MAX or
                    (position is not None and (type(position) is not int or not 0 <= position <= total))):
                raise ValueError('Invalid configuration page result')
            for row in rows:
                if (type(row) is not list or len(row) not in (5, 6) or type(row[2]) is not int or row[2] < 0 or
                        any(type(row[index]) is not str for index in (0, 1, 3, 4)) or
                        len(row[3].encode('utf-8')) > 16384 or
                        (len(row) == 6 and (type(row[5]) is not list or not valid_spans(row[3], row[5])))):
                    raise ValueError('Invalid configuration row')
            if len(json.dumps(payload, ensure_ascii=False).encode('utf-8')) > 1024 * 1024:
                raise ValueError('Configuration page exceeds limit')
            if payload['status'] == 'unavailable' and (rows or total or position is not None):
                raise ValueError('Unavailable page contains data')
            if payload['status'] == 'ready' and not _valid_page_progress(payload):
                raise ValueError('Invalid configuration page progress')
            if 'device_counts' in payload:
                counts = payload['device_counts']
                # one count for each device on the page: how many matches that device has under the filter
                if (type(counts) is not dict or set(counts) != {row[1] for row in rows} or
                        any(type(value) is not int or not 1 <= value <= total for value in counts.values())):
                    raise ValueError('Invalid configuration device counts')
            if 'overall_total' in payload and (type(payload['overall_total']) is not int or
                    not total <= payload['overall_total'] <= 10000 or
                    payload['status'] == 'unavailable' and payload['overall_total']):
                raise ValueError('Invalid configuration page total')
        return message
    if kind in {'monitor_history', 'monitor_history_result'}:
        optional = {'sort', 'descending', 'group', 'filter_field', 'filter_text'} if kind == 'monitor_history' else {'counts', 'total'}
        base = FIELDS[kind] - optional - {'summary', 'series', 'since', 'until', 'names', 'names_view'}
        # The series kinds (ping_series) name a date range in their query, and their answer carries ``series``. A
        # sorted page of a saved round may ask for its Infoblox names, and its answer counts them (D-202).
        allowed = ((base, base | optional, base | optional | {'since', 'until'}, base | optional | {'names'},
                    base | optional | {'names', 'names_view'})
                   if kind == 'monitor_history' else
                   (base, base | {'total'}, base | optional, base | optional | {'summary'},
                    base | {'total', 'series'}, base | optional | {'names'}))
        if message['job_id'] is not None or set(payload) not in allowed:
            raise ValueError('Invalid history envelope')
        query_id = payload['query_id']
        if not isinstance(query_id, str) or not query_id or len(query_id) > 128 or not query_id.isascii() or not query_id.isprintable():
            raise ValueError('Invalid query ID')
        cursor = payload['cursor'] if kind == 'monitor_history' else payload['next_cursor']
        if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 1024 or not re.fullmatch(r'[A-Za-z0-9_-]+', cursor)):
            raise ValueError('Invalid history cursor')
        if kind == 'monitor_history' and (payload['kind'] in SERIES_KINDS or 'since' in payload):
            from cn_tool.utils.ping_series import valid_query
            if not valid_query({key: value for key, value in payload.items() if key != 'query_id'}):
                raise ValueError('Invalid history query')
        elif kind == 'monitor_history_result' and 'series' in payload:
            from cn_tool.utils.ping_series import valid_info, valid_item
            items, error = payload['items'], payload['error']
            if (error is not None or not valid_info(payload['series']) or not isinstance(items, list) or
                    len(items) > 1024 or
                    type(payload.get('total')) is not int or payload['total'] < len(items) or
                    not any(all(valid_item(item_kind, item) for item in items) for item_kind in SERIES_KINDS)):
                raise ValueError('Invalid history series')
        elif kind == 'monitor_history':
            from cn_tool.utils.ping_coverage import PAGE_FILTERS, PAGE_GROUPS, PAGE_SORTS
            from cn_tool.utils.ping_history import (NAME_FIELDS, NAMES_SOURCES, _history_decode_cursor, _history_int,
                                                    _history_run_id, _sorted_history_decode)
            from cn_tool.utils.ping_store import REQUEST_FIELDS, SORTED_PAGE_MAX
            page_kind, parent, limit = payload['kind'], payload['parent'], payload['limit']
            named = payload.get('names')
            if 'names_view' in payload:
                view = payload['names_view']
                if named != 'current' or (view is not None and not names_views.valid_view(view)):
                    raise ValueError('Invalid current names view')
            if 'names' in payload and (page_kind != 'hosts' or named not in NAMES_SOURCES):
                raise ValueError('Invalid history query')
            # A sorted host page ("All" rows per page) takes up to SORTED_PAGE_MAX rows; every other page 100.
            most = SORTED_PAGE_MAX if page_kind in ('hosts', 'coverage') and 'sort' in payload else 100
            if (page_kind not in ('requests', 'runs', 'rounds', 'hosts', 'template', 'coverage', 'saved_view') or
                    not _history_int(limit) or limit > most or
                    (page_kind == 'requests' and parent is not None) or
                    (page_kind in ('runs', 'hosts', 'coverage') and not _history_int(parent)) or
                    (page_kind in ('rounds', 'template') and not _history_run_id(parent)) or
                    (page_kind == 'template' and (cursor is not None or limit != 1)) or
                    (page_kind == 'saved_view' and (cursor is not None or limit != 1 or 'sort' in payload
                     or not isinstance(parent, str) or not re.fullmatch('[0-9a-f]{64}', parent))) or
                    (page_kind == 'coverage' and 'sort' not in payload)):  # a fold is always paged in an order
                raise ValueError('Invalid history query')
            if 'sort' in payload:
                fields = {'hosts': ('host', 'status', 'address', 'result') + (NAME_FIELDS if named else ()),
                          'coverage': PAGE_SORTS, 'requests': REQUEST_FIELDS,
                          'runs': ('started', 'status', 'rounds', 'interval')}.get(page_kind, ())
                filters = (*(PAGE_FILTERS if page_kind == 'coverage' else fields), 'any')  # 'any': every column
                groups = {'hosts': ('all', 'answered', 'no_response', 'problem', 'other'),
                          'coverage': PAGE_GROUPS}.get(page_kind, ('all',))
                if (not fields or payload['sort'] not in ('', *fields) or
                        type(payload['descending']) is not bool or payload['group'] not in groups or
                        payload['filter_field'] not in filters or
                        not isinstance(payload['filter_text'], str) or len(payload['filter_text']) > 256):
                    raise ValueError('Invalid history ordering')
                options = [payload[k] for k in ('sort', 'descending', 'group', 'filter_field', 'filter_text')]
                options += [named] if named else []
                if 'names_view' in payload:
                    options.append(payload['names_view'])
                if cursor is not None:
                    if page_kind == 'hosts':
                        _sorted_history_decode(cursor, parent, options)
                    else:
                        _sorted_history_decode(cursor, parent, [page_kind, *options], kind=page_kind)
            elif cursor is not None:
                _history_decode_cursor(cursor, page_kind, parent)
        else:
            items, error = payload['items'], payload['error']
            if 'total' in payload and (type(payload['total']) is not int or payload['total'] < 0):
                raise ValueError('Invalid history total')
            # A summary belongs to a coverage page alone: its counts are the statuses, not the hosts' groups.
            from cn_tool.utils.ping_coverage import PAGE_COUNTS
            coverage = 'summary' in payload
            if 'counts' in payload and (
                    not isinstance(payload['counts'], dict) or
                    set(payload['counts']) != (set(PAGE_COUNTS) if coverage else {'answered', 'no_response', 'problem', 'other'}) or
                    any(type(n) is not int or n < 0 for n in payload['counts'].values()) or
                    payload['total'] > sum(payload['counts'].values())):
                raise ValueError('Invalid history counts')
            if coverage and not _valid_coverage_summary(payload['summary']):
                raise ValueError('Invalid history summary')
            names = payload.get('names')
            if 'names' in payload and (not isinstance(names, dict) or set(names) - {'view'} != {'addresses', 'known', 'described'}
                                       or any(type(names[k]) is not int or not 0 <= names[k] <= 2**63 - 1
                                              for k in ('addresses', 'known', 'described'))
                                       or (names.get('view') is not None and not names_views.valid_view(names['view']))
                                       or max(names['known'], names['described']) > names['addresses']):
                raise ValueError('Invalid history names')
            # The controller and the worker hold each page to the limit its request asked for.
            from cn_tool.utils.ping_store import SORTED_PAGE_MAX
            if (not isinstance(items, list) or len(items) > SORTED_PAGE_MAX or
                    (error is not None and not isinstance(error, str))):
                raise ValueError('Invalid history result')
            for item in items:
                if not any(valid_monitor_history_item(item_kind, item)
                           for item_kind in (('coverage',) if coverage else ('requests', 'runs', 'rounds', 'hosts', 'template', 'saved_view'))):
                    raise ValueError('Invalid history item')
        return message
    if kind in {'monitor_live_map', 'monitor_live_map_result', 'monitor_live_host', 'monitor_live_host_result'}:
        if message['job_id'] is not None or set(payload) != FIELDS[kind]:
            raise ValueError('Invalid live map envelope')
        if any(not isinstance(payload[k], str) or not payload[k] or len(payload[k]) > 128 or
                   not payload[k].isascii() or not payload[k].isprintable()
               for k in ('job_id', 'run_id', 'query_id')):
            raise ValueError('Invalid live map identifier')
        if type(payload['revision']) is not int or payload['revision'] < 0:
            raise ValueError('Invalid live map revision')
        if 'show' in payload and (type(payload['show']) is not int or not -1 <= payload['show'] < MAP_CELLS_MAX):
            raise ValueError('Invalid live map block')
        if 'block' in payload and any(type(payload[k]) is not int or not 0 <= payload[k] < MAP_CELLS_MAX
                                      for k in ('block', 'cell')):
            raise ValueError('Invalid live map cell')
        if kind.endswith('_result'):
            answer = payload['map' if kind == 'monitor_live_map_result' else 'host']
            if (payload['status'] not in ('ready', 'not_ready', 'expired', 'unavailable') or
                    type(payload['current_revision']) is not int or payload['current_revision'] < 0 or
                    (answer is None) != (payload['status'] != 'ready')):
                raise ValueError('Invalid live map result')
            if answer is not None and not (_valid_live_map(answer) if kind == 'monitor_live_map_result'
                                           else _valid_live_host(answer)):
                raise ValueError('Invalid live map answer')
        return message
    if kind in {'monitor_live_changes', 'monitor_live_changes_result'}:
        _validate_changes(kind, message, payload)
        return message
    if kind in {'monitor_live_page', 'monitor_live_page_result'}:
        optional = {'sort', 'descending', 'group', 'filter_field', 'filter_text'} if kind == 'monitor_live_page' else {'total', 'counts'}
        base = FIELDS[kind] - optional - {'filter_exact', 'names'}
        allowed = (base, base | optional)
        if kind == 'monitor_live_page':
            # ``filter_exact`` qualifies a filter, so it travels only with one.
            allowed += (base | {'sort', 'descending', 'group'}, base | optional | {'filter_exact'})
            # ``names`` (R4-08d: the tab draws the Infoblox columns) travels only with a sort: with the table's query.
            allowed += tuple(fields | {'names'} for fields in allowed[1:])
        else:
            allowed += tuple(fields | {'names'} for fields in allowed)  # what the round's addresses are known by
        if message['job_id'] is not None or set(payload) not in allowed:
            raise ValueError('Invalid live page envelope')
        if any(not isinstance(payload[k], str) or not payload[k] or len(payload[k]) > 128 or
                   not payload[k].isascii() or not payload[k].isprintable()
               for k in ('job_id', 'run_id', 'query_id')):
            raise ValueError('Invalid live page identifier')
        if any(type(payload[k]) is not int or payload[k] < 0 for k in ('revision', 'offset')):
            raise ValueError('Invalid live page position')
        if kind == 'monitor_live_page':
            if type(payload['limit']) is not int or not 1 <= payload['limit'] <= LIVE_PAGE_MAX:
                raise ValueError('Invalid live page limit')
            if 'names' in payload and payload['names'] is not True:
                raise ValueError('Invalid live page names')
            if 'sort' in payload and (payload['sort'] not in (('', *LIVE_FILTERS, *LIVE_NAMES) if 'names' in payload
                                                              else ('', *LIVE_FILTERS)) or
                                      type(payload['descending']) is not bool or
                                      payload['group'] not in ('all', 'answered', 'no_response', 'problem', 'other')):
                raise ValueError('Invalid live page ordering')
            if 'filter_field' in payload and (payload['filter_field'] not in (*LIVE_FILTERS, 'any') or
                    not isinstance(payload['filter_text'], str) or len(payload['filter_text']) > 256 or
                    type(payload.get('filter_exact', False)) is not bool):
                raise ValueError('Invalid live page filter')
        else:
            rows = payload['rows']
            if 'total' in payload and (type(payload['total']) is not int or payload['total'] < 0 or
                    not isinstance(payload['counts'], dict) or
                    set(payload['counts']) != {'answered', 'no_response', 'problem', 'other'} or
                    any(type(n) is not int or n < 0 for n in payload['counts'].values()) or
                    payload['total'] > sum(payload['counts'].values())):
                raise ValueError('Invalid live page counts')
            if (payload['status'] not in ('ready', 'not_ready', 'expired', 'unavailable') or
                    type(payload['current_revision']) is not int or payload['current_revision'] < 0 or
                    (payload['next_offset'] is not None and
                     (type(payload['next_offset']) is not int or payload['next_offset'] < 0)) or
                    not isinstance(rows, list) or len(rows) > LIVE_PAGE_MAX):
                raise ValueError('Invalid live page result')
            if 'names' in payload and (payload['status'] != 'ready' or not _valid_live_names(payload['names'])):
                raise ValueError('Invalid live page names')
            # Every row has the two names fields or none has (the query asked for them or it did not).
            keys = {'host', 'address', 'result', 'tcp'} | (set(LIVE_NAMES) if rows and isinstance(rows[0], dict)
                                                           and 'name' in rows[0] else set())
            if rows and payload['status'] == 'ready' and (len(keys) > 4) != ('names' in payload):
                raise ValueError('Invalid live page names')  # the rows' fields and the round's counts: both or neither
            for row in rows:
                if (not isinstance(row, dict) or set(row) != keys or
                        any(not isinstance(row[k], str) for k in ('host', 'address', 'result')) or
                        any(not isinstance(row[k], str) or len(row[k]) > LIVE_NAME_MAX for k in keys & set(LIVE_NAMES)) or
                        not isinstance(row['tcp'], list) or len(row['tcp']) > 5 or
                        any(not isinstance(t, dict) or set(t) != {'port', 'result'} or
                            type(t['port']) is not int or not 1 <= t['port'] <= 65535 or
                            not isinstance(t['result'], str) for t in row['tcp'])):
                    raise ValueError('Invalid live row')
            if payload['status'] != 'ready' and (rows or payload['next_offset'] is not None):
                raise ValueError('Non-ready pages cannot contain rows')
        return message
    required = FIELDS[kind] - ({'path', 'error', 'filename'} if kind == 'report_snapshot' else set())
    if kind == 'lookup':
        if payload.get('lookup_type') != 'monitor':
            required -= {'interval_seconds', 'duration_seconds'}
            if {'interval_seconds', 'duration_seconds'} & payload.keys():
                raise ValueError('Timing requires Monitor')
        if payload.get('lookup_type') not in ('ping', 'monitor'):
            required -= {'tcp_ports'}
            if 'tcp_ports' in payload:
                raise ValueError('Ports require Ping or Monitor')
        required -= {'refresh', 'for_job', 'networks', 'for_round', 'view'}
        if 'view' in payload and not names_views.valid_view(payload['view']):
            raise ValueError('Invalid names view')
        if payload.get('lookup_type') != 'names':
            required -= {'names_for'}
            if {'names_for', 'for_job', 'refresh', 'networks', 'for_round', 'view'} & payload.keys():
                raise ValueError('Names fields require a names lookup')
    if kind == 'monitor_update':
        # 'hosts': how many hosts the run probes, 0 until it knows; it stays between two rounds, when 'total' is 0.
        counts = ('revision', 'completed', 'total', 'current_rounds', 'earlier_rounds', 'skipped_slots', 'hosts')
        # 'changes_seq': the newest sequence number of the run's change feed, 0 before its first change.
        if (payload.get('lookup_type') != 'monitor' or not _seq(payload.get('changes_seq')) or not isinstance(payload.get('run_id'), str)
                or not payload['run_id'] or len(payload['run_id']) > 128 or not payload['run_id'].isascii()
                or not payload['run_id'].isprintable() or any(type(payload.get(k)) is not int or payload[k] < 0 for k in counts)
                or payload['completed'] > payload['total']
                or not all(_valid_moment(payload.get(k)) for k in ('round_at', 'next_at'))):
            raise ValueError('Invalid Monitor update')
    if kind == 'progress':
        required -= {'completed', 'total'}
        if ('completed' in payload) != ('total' in payload):
            raise ValueError('Counts must be paired')
        if 'completed' in payload and (payload.get('lookup_type') not in ('ping', 'names') or
                any(type(payload[k]) is not int or payload[k] < 0 for k in ('completed', 'total')) or
                payload['completed'] > payload['total']):
            raise ValueError('Invalid progress counts')
    if kind == 'partial_result':
        rows, completed, total = payload.get('rows'), payload.get('completed'), payload.get('total')
        # The rows of one batch of a Ping, as the final result will hold them (the columns of a plugin come later).
        if (payload.get('lookup_type') != 'ping' or type(rows) is not list or not 1 <= len(rows) <= PARTIAL_BATCH_MAX or
                any(not isinstance(row, dict) or not {'Host', 'Address', 'Result'} <= set(row) or
                    any(not isinstance(k, str) or not isinstance(v, str) or len(k) > PARTIAL_KEY_MAX or
                        len(v) > PARTIAL_VALUE_MAX for k, v in row.items()) for row in rows) or
                type(completed) is not int or type(total) is not int or
                not len(rows) <= completed <= total <= PING_ROWS_MAX):
            raise ValueError('Invalid partial result')
        if len(json.dumps(rows, ensure_ascii=False, allow_nan=False).encode('utf-8')) > PARTIAL_BYTES_MAX:
            raise ValueError('Partial result exceeds limit')
    if kind == 'error':
        required -= {'sign_in_again'}  # only a job whose typed password Infoblox refused says it
    if kind == 'error' and message['job_id'] is None:
        required -= {'lookup_type'}
        if {'lookup_type', 'sign_in_again'} & payload.keys():
            raise ValueError('Session error must be untyped')
    if kind == 'credentials_reply':
        required -= {'remember'}
    if kind == 'shutdown':
        required -= {'interrupted'}
    if kind == 'credentials_required':
        required -= {'store_supported', 'refused', 'tries_left'}
        refused, tries = payload.get('refused', False), payload.get('tries_left', SIGN_IN_TRIES)
        if type(tries) is not int or not 1 <= tries <= SIGN_IN_TRIES or ('tries_left' in payload and payload.get('need_password') is not True):
            raise ValueError('Invalid sign-in tries')
        if type(refused) is not bool or refused != ('tries_left' in payload and tries < SIGN_IN_TRIES):
            raise ValueError('Invalid refused sign-in')
    if kind == 'ready':
        required -= {'report_warning', 'report_state', 'omnibox', 'site_code_pattern', 'network_view', 'monitor_names'}  # the Start box's two facts: optional
        if type(payload.get('site_code_pattern', '')) is not str or len(payload.get('site_code_pattern', '')) > 1024:
            raise ValueError('Invalid site code pattern')
        if not names_views.valid_view(payload.get('network_view', '')):
            raise ValueError('Invalid configured network view')
    if kind == 'lookup_context':
        required -= {'views', 'default_view'}
        views = payload.get('views', [])
        if (not isinstance(views, list) or len(views) > names_views.VIEWS_MAX or
                not all(name and names_views.valid_view(name) for name in views) or len(set(views)) != len(views) or
                (payload.get('default_view') is not None and not names_views.valid_view(payload['default_view']))):
            raise ValueError('Invalid network view list')
    if not required <= set(payload):
        raise ValueError('Missing payload fields')
    for key, value in payload.items():
        if key in {'reply', 'result', 'state', 'outcome', 'report_state'} or (key == 'rows' and kind == 'partial_result'):
            continue  # (a partial result's rows are validated above)
        if key == 'tcp_ports':
            if (not isinstance(value, list) or len(value) > 5 or
                    any(type(port) is not int or not 1 <= port <= 65535 for port in value) or
                    len(set(value)) != len(value)):
                raise ValueError('Invalid TCP ports')
        elif key in {'interval_seconds', 'duration_seconds'}:
            if key == 'duration_seconds' and value is None:
                continue
            if type(value) is not int or not 10 <= value <= 2**53 - 1:
                raise ValueError('Invalid Monitor timing')
        elif key in {'completed', 'total', 'revision', 'current_rounds', 'earlier_rounds', 'skipped_slots',
                     'round_at', 'next_at', 'hosts', 'changes_seq', 'tries_left', 'for_round'}:
            continue  # (a names lookup's 'for_round' is checked below)
        elif key == 'inputs':
            if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
                raise ValueError('Invalid inputs')
        elif key == 'views':
            continue  # validated with lookup_context
        elif key == 'networks':
            if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
                raise ValueError('Invalid networks')
        elif key.startswith('need_') or key in {'interrupted', 'remember', 'pending', 'store_supported', 'sign_in_again', 'refused',
                                               'infoblox_configured', 'config_found', 'omnibox', 'refresh', 'monitor_names'}:
            if type(value) is not bool:
                raise ValueError('Invalid credential flag')
        elif key == 'code':
            if type(value) is not int:
                raise ValueError('Invalid code')
        elif key in {'config_file', 'default_view'} and value is None:
            continue
        elif not isinstance(value, str):
            raise ValueError('Invalid payload value')
    if kind == 'lookup' and payload.get('lookup_type') == 'demob':
        raise ValueError('Demobilization requires a preview and consent')
    if kind == 'lookup' and payload.get('lookup_type') == 'config_search':
        inputs = payload['inputs']
        if (len(inputs) > 200 or any(len(value) > 1024 or any(c in value for c in '\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029') for value in inputs) or
                sum(len(value.encode('utf-8')) for value in inputs) + max(0, len(inputs) - 1) > 65536):
            raise ValueError('Configuration input exceeds limits')
    if kind == 'lookup' and payload.get('lookup_type') == 'monitor' and payload['duration_seconds'] is not None and payload['duration_seconds'] < payload['interval_seconds']:
        raise ValueError('Duration must be at least the interval')
    if 'lookup_type' in payload and payload['lookup_type'] not in ('subnet', 'ip', 'ping', 'monitor', 'config_search', 'demob', 'names',
                                                                   'descriptions', 'views'):
        raise ValueError('Invalid lookup type')
    if kind == 'lookup' and payload['lookup_type'] in ('descriptions', 'views') and payload['inputs']:
        raise ValueError('This lookup takes no inputs')
    if kind == 'lookup' and payload['lookup_type'] == 'names':
        # A Ping's addresses are given (canonical, at most what one job covers), with its target networks. A
        # Monitor's are read in the worker, from the latest round of the Monitor that is job 'for_job'; given
        # addresses only narrow them.
        inputs, ping, job = payload['inputs'], payload['names_for'] == 'ping', payload.get('for_job')
        networks = payload.get('networks', [])
        # A saved round's (D-202) are read in the worker too, from the round 'for_round' names, and none is given.
        history, round_id = payload['names_for'] == 'history', payload.get('for_round')
        if (payload['names_for'] not in names_lookup.FOR or len(inputs) > names_lookup.COVER_MAX
                or (ping and not inputs) or (ping or history) != (job is None)
                or history != (round_id is not None) or (history and (inputs or type(round_id) is not int
                                                                      or not 1 <= round_id <= 2**63 - 1))
                or (networks and not ping) or len(networks) > names_lookup.TARGETS_MAX
                or names_lookup.networks_of(networks) != networks
                or (job is not None and not 1 <= len(job) <= names_lookup.JOB_MAX)
                or any(names_lookup.canonical(address) != address for address in inputs)
                or len(set(inputs)) != len(inputs)):
            raise ValueError('Invalid names lookup')
    if kind == 'lookup_context' and payload['lookup_type'] in ('ping', 'monitor', 'config_search'):
        raise ValueError('Ping and Monitor have no lookup context')
    if kind == 'credentials_reply' and payload['reply'] is not None:
        reply = payload['reply']
        if not isinstance(reply, dict) or set(reply) != {'username', 'password'} or not all(isinstance(v, str) for v in reply.values()):
            raise ValueError('Invalid credential reply')
    if kind == 'result':
        outcome = payload['outcome']
        counts = {'matched_count', 'invalid_count', 'resolution_error_count', 'miss_count', 'warning_count'}
        if (not isinstance(payload['result'], dict) or not isinstance(outcome, dict)
                or set(outcome) != counts | {'kind', 'message', 'stopped', 'details'}
                or not isinstance(outcome['kind'], str)
                or outcome['kind'] not in {'matched', 'partial', 'no_match', 'invalid', 'lookup_error', 'stopped'}
                or not isinstance(outcome['message'], str) or type(outcome['stopped']) is not bool
                or not isinstance(outcome['details'], dict)
                or any(type(outcome[key]) is not int or outcome[key] < 0 for key in counts)):
            raise ValueError('Invalid outcome')
        if payload['lookup_type'] in ('config_search', 'demob'):
            result = payload['result']
            if (set(result) != {'status', 'total', 'errors', 'missing_nets'} or
                    result['status'] not in ('complete', 'invalid', 'stopped', 'incomplete', 'limit',
                                             'unsupported_plugin', 'cached_unavailable', 'repository_disabled',
                                             'repository_unavailable') or
                    type(result['total']) is not int or not 0 <= result['total'] <= 10000 or
                    type(result['errors']) is not list or len(result['errors']) > 200 or
                    type(result['missing_nets']) is not list or len(result['missing_nets']) > 200 or
                    any(type(net) is not str or len(net) > 32 for net in result['missing_nets']) or
                    any(type(error) is not dict or set(error) != {'line', 'reason'} or
                        type(error['line']) is not int or not 1 <= error['line'] <= 200 or
                        type(error['reason']) is not str or len(error['reason']) > 2048
                        for error in result['errors']) or
                    (result['status'] != 'complete' and (result['total'] or result['missing_nets']))):
                raise ValueError('Invalid configuration result')
        if payload['lookup_type'] == 'descriptions':
            from .target_descriptions import valid_result
            if not valid_result(payload['result']) or outcome['stopped'] != (payload['result']['ended'] == 'stopped'):
                raise ValueError('Invalid descriptions result')
        if payload['lookup_type'] == 'views' and payload['result']:
            raise ValueError('Unexpected result fields for List views')
        if payload['lookup_type'] == 'names':
            if (not names_lookup.valid_result(payload['result'])
                    or outcome['stopped'] != (payload['result']['ended'] == 'stopped')):
                raise ValueError('Invalid names result')
        if payload['lookup_type'] == 'monitor':
            result = payload['result']
            fields = {'run_id', 'current_rounds', 'earlier_rounds', 'skipped_slots', 'history_error', 'probe_failed'}
            run_id = result.get('run_id')
            before_start = (run_id == '' and outcome['stopped'] and outcome['kind'] == 'stopped' and
                            result.get('history_error') == '' and result.get('probe_failed') is False and
                            all(result.get(k) == 0 for k in ('current_rounds', 'earlier_rounds', 'skipped_slots')))
            if (set(result) != fields or not isinstance(run_id, str) or
                    (not before_start and (not run_id or not run_id.isascii() or not run_id.isprintable())) or len(run_id) > 128 or
                    any(type(result[k]) is not int or result[k] < 0 for k in ('current_rounds', 'earlier_rounds', 'skipped_slots')) or
                    not isinstance(result['history_error'], str) or type(result['probe_failed']) is not bool):
                raise ValueError('Invalid Monitor result')
        if payload['lookup_type'] == 'ping':
            result = payload['result']
            fields = {'rows', 'input_errors', 'resolution_errors', 'stopped', 'icmp_available'}
            if (set(result) != fields or type(result['stopped']) is not bool or
                    type(result['icmp_available']) is not bool or result['stopped'] != outcome['stopped'] or
                    not isinstance(result['rows'], list) or
                    any(not isinstance(row, dict) or not {'Host', 'Address', 'Result'} <= set(row) or
                        any(not isinstance(k, str) or not isinstance(v, str)
                            for k, v in row.items()) for row in result['rows']) or
                    any(not isinstance(result[key], list) or any(not isinstance(item, dict) or
                        set(item) != {'object', 'reason'} or any(not isinstance(v, str) for v in item.values())
                        for item in result[key]) for key in ('input_errors', 'resolution_errors'))):
                raise ValueError('Invalid Ping result')
            details = outcome['details']
            probe_errors = details.get('probe_errors', 0)
            if (set(details) - {'unattempted', 'attempted_incomplete', 'probe_errors'} or
                    type(probe_errors) is not int or 'probe_errors' in details and probe_errors < 1 or
                    probe_errors and outcome['kind'] not in {'partial', 'stopped'} or
                    any(not isinstance(details.get(key, []), list) or
                        any(not isinstance(item, str) for item in details.get(key, []))
                        for key in ('unattempted', 'attempted_incomplete')) or
                    any(len(details.get(key, [])) != len(set(details.get(key, [])))
                        for key in ('unattempted', 'attempted_incomplete')) or
                    bool(set(details.get('unattempted', [])) & set(details.get('attempted_incomplete', []))) or
                    outcome['matched_count'] != len(result['rows']) or
                    outcome['invalid_count'] != len(result['input_errors']) or
                    outcome['resolution_error_count'] != len(result['resolution_errors']) or
                    outcome['miss_count'] != 0 or outcome['warning_count'] != 0 or
                    outcome['kind'] == 'no_match' or
                    (result['stopped'] and outcome['kind'] not in {'stopped', 'lookup_error'}) or
                    (not result['stopped'] and outcome['kind'] == 'stopped') or
                    (outcome['kind'] in {'matched', 'partial'} and not result['rows']) or
                    (outcome['kind'] == 'matched' and (result['input_errors'] or result['resolution_errors'])) or
                    (outcome['kind'] == 'partial' and not (result['input_errors'] or result['resolution_errors'] or probe_errors)) or
                    (outcome['kind'] == 'invalid' and (result['rows'] or result['resolution_errors']))):
                raise ValueError('Invalid Ping outcome')
        try:
            json.dumps(outcome['details'], allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError('Invalid outcome details') from exc
    report = payload.get('report_state') if kind == 'ready' else payload.get('state') if kind == 'report_state' else None
    if kind == 'report_state' or (kind == 'ready' and 'report_state' in payload):
        if not _valid_report_state(report):
            raise ValueError('Invalid report state')
    if (kind in {'lookup', 'cancel', 'result', 'progress', 'partial_result', 'report_state', 'lookup_context', 'credentials_required',
                 'credentials_checked', 'monitor_update'}
            or (kind == 'error' and message['job_id'] is not None)) and not message['job_id']:
        raise ValueError('Job ID required')
    return message


def encode(message):
    return json.dumps(validate(message), ensure_ascii=False, allow_nan=False).encode('utf-8')


def decode(data):
    try:
        return validate(json.loads(data.decode('utf-8')))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError('Invalid JSON message') from exc
