"""Persistent cn runtime; its sole reader stays responsive during blocking work."""
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Condition, Event, Lock, RLock, Thread
from uuid import uuid4

from cn_tool.core.interaction import AuthenticationFailed, AuthenticationRequired, CredentialReply
from cn_tool.core.operation import OperationCancelled
from cn_tool.core.runtime import RuntimeSession, SetupRequired, abort_initialization
from . import doctor, names_describe, names_history, names_lookup, names_views, ping_partial, target_descriptions
from .config_pages import config_search_page
from .interrupts import ignore_console_interrupts as _ignore_parent_interrupts
from .lookup_scope import _remember_refusal, ensure_lookup_scope, infoblox_configured, ready_site_pattern
from .report_gate import GatedControl, ReportGate, report_turn
from .worker_slots import BUSY_MESSAGES, MONITOR, ONE_SHOT, Slot, SlotGate, slot_name
from .protocol import COMMANDS, SIGN_IN_TRIES, decode, encode, envelope, valid_monitor_history_item

_ignore_parent_interrupts()


def finish_lookup_report(ctx, module, lookup):
    from .reports import finish_lookup_report as finish
    status = asdict(finish(ctx, module, lookup))
    return dict(status, status=status['state'])


def finish_ip_lookup_report(ctx, module, lookup):
    from .reports import finish_ip_lookup_report as finish
    status = asdict(finish(ctx, module, lookup))
    return dict(status, status=status['state'])


def finish_ping_report(ctx, module, rows):
    from .reports import finish_ping_report as finish
    status = asdict(finish(ctx, module, rows))
    return dict(status, status=status['state'])


def snapshot_report(ctx, destination, cancel=None):
    from .reports import snapshot_report as snapshot
    path = destination / (uuid4().hex + '.xlsx')
    snapshot(ctx, path, cancel)
    return path


COVERAGE_GONE = 'This target line is no longer in the Ping history.'


class CoverageExportRefused(Exception):
    """An Unseen download that cannot be made, for a reason the page can state: ``str(error)`` is that reason."""


def coverage_export(history_ctx, directory, parent, stop=None):
    """
    Write the ``Unseen`` rows of request ``parent`` (the rows ``cn monitor --available`` prints for ``unseen``, minus
    the ``Not tested`` ones: ``unseen_rows``, whole history, whatever page or filter the table shows) as CSV under
    ``directory``. Each export gets a folder of its own, so that a second one of the same line never takes the first
    one's file from under its download. Returns the path and the name to offer, ``cn-unseen-<short id>.csv``.

    @raise CoverageExportRefused: the history file or the request is gone, or the line has no ``Unseen`` host (no
        file is written then, not even an empty one).
    @raise StoreError: the history cannot be read, or a stored round does not fit its request.
    @raise CoverageStopped: ``stop()`` was true.
    """
    from cn_tool.modules.ping_monitor import _when
    from cn_tool.utils import ping_history
    from cn_tool.utils.ping_coverage import UNSEEN, read_coverage, unseen_rows
    from cn_tool.utils.ping_store import PingStore
    from cn_tool.utils.render import csv_bytes
    store = PingStore.open(ping_history.history_file(history_ctx), write=False)
    if store is None:
        raise CoverageExportRefused(COVERAGE_GONE)
    with store:
        with store.snapshot():
            info = store.request_by_id(parent)
            if info is None:
                raise CoverageExportRefused(COVERAGE_GONE)
            coverage = read_coverage(store, info, stop=stop)
    rows = [row for row in unseen_rows(coverage, 'csv', _when) if row['Status'] == UNSEEN]
    if not rows:
        raise CoverageExportRefused('No never-seen IPs to download.')
    folder = Path(directory) / uuid4().hex
    folder.mkdir()
    name = f'cn-unseen-{ping_history.short_id(info.key)}.csv'
    path = folder / name
    path.write_bytes(csv_bytes('unseen', rows))
    return path, name


class VaultCancellation:
    """Cancel the active helper without poisoning later queued vault actions."""
    def __init__(self):
        self.shutdown = Event()
        self.current = Event()
        self.action = None

    def is_set(self):
        return self.shutdown.is_set() or self.current.is_set()

    def begin(self, action):
        self.current = Event()
        self.action = action

    def cancel_active(self):
        if self.action in {'load', 'save'}:
            self.current.set()


class WorkerInteraction:
    def __init__(self, emit, stopping):
        self.emit, self.stopping = emit, stopping
        self.condition = Condition()
        self.request_id = None
        self.reply = None
        self.answered = False
        self.closing = False
        self.vault_stop = VaultCancellation()
        self.endpoint = None
        self.store = None
        self.store_queue = None
        self.store_thread = None
        self.identity = None
        self.generation = 0
        self.last_forget = None
        self.pending_save = None
        self.restored = False
        self.store_support = {}
        self.restore_attempts = set()
        self.prompt_count = 0
        self.typed_count = 0  # passwords the dialog was answered with (lookup_scope asks again only for those)
        self.typed_username = ''
        self.tries_left = 0  # above 0: lookup_scope checks the password asked for, and takes this many more

    def rebind(self, endpoint):
        """
        After a reload: saved logins are looked up again, for ``endpoint``, and Forget has no login selected until
        one is used again.
        """
        with self.condition:
            # No generation bump: a queued "remember me" save names the old endpoint's scope and still belongs there.
            self.restore_attempts.clear()
            self.store_support = {}
            self.identity = None
            self.restored = False
            self.endpoint = endpoint

    def bind(self, endpoint, store):
        self.endpoint, self.store = endpoint, store
        self.store_queue = Queue()
        self.store_thread = Thread(target=self._store_loop, daemon=True)
        self.store_thread.start()

    def _status(self, account, username, status, message='', pending=False):
        self.emit('credential_store_state', dict(account=account, username=username,
                  status=status, message=message, pending=pending))

    def _store_loop(self):
        """Serialize helpers separately from prompts and the sole pipe reader."""
        while True:
            item = self.store_queue.get()
            if item is None:
                return
            action, scope, username, password, generation, done, result = item
            with self.condition:
                # A requested deletion survives a later prompt cancellation or
                # initialization failure; it must follow any dispatched save.
                stale = action != 'forget' and (generation != self.generation or self.closing)
                if not stale:
                    self.vault_stop.begin(action)
            if not stale:
                try:
                    if action == 'save':
                        value = self.store.save(scope, username, password)
                    else:
                        value = getattr(self.store, action)(scope, username)
                except Exception:
                    from .credential_store import VaultResult
                    message = 'Native credential storage operation failed.'
                    if action != 'load':
                        message += ' The operation outcome is unknown.'
                    value = VaultResult('error', message=message)
                with self.condition:
                    self.vault_stop.action = None
                    stale = self.closing or (generation != self.generation and
                                             (action != 'forget' or generation != self.last_forget))
                    if not stale:
                        result.append(value)
                        if action != 'load':
                            message = value.message
                            if value.status == 'deleted':
                                message = 'Saved credentials forgotten.'
                            elif value.status == 'saved':
                                message = 'Credentials saved on this computer.'
                            self._status(scope.account, username, value.status, message)
            if done is not None:
                done.set()
            # Do not retain the last helper request or response while idle.
            item = password = result = value = None

    def _queue(self, action, scope, username='', password='', generation=None, done=None, result=None):
        self.store_queue.put((action, scope, username, password,
                              self.generation if generation is None else generation, done,
                              result if result is not None else []))

    def select(self, account, username):
        if self.store is not None:
            from .credential_store import CredentialScope
            with self.condition:
                self.identity = (CredentialScope(self.endpoint, account), username)

    def forget(self):
        with self.condition:
            self.generation += 1
            self.request_generation = self.generation  # Remember ticked in the dialog that is open still saves
            self.pending_save = None
            if self.closing:
                return
            if not self.identity or not self.identity[1]:
                self._status('', '', 'missing', 'No saved-login identity is selected yet.')
                return
            scope, username = self.identity
            self.last_forget = self.generation
            self._status(scope.account, username, 'pending', 'Forgetting saved credentials…', True)
            self._queue('forget', scope, username)

    def commit(self):
        with self.condition:
            if self.pending_save and not self.closing and not self.stopping.is_set():
                scope, username, password, generation = self.pending_save
                self._status(scope.account, username, 'pending', 'Saving credentials…', True)
                self._queue('save', scope, username, password, generation)
            self.pending_save = None

    def discard(self):
        with self.condition:
            self.generation += 1
            self.pending_save = None

    def close_store(self):
        if self.store_queue is not None:
            self.store_queue.put(None)
            self.store_thread.join()

    def prompt(self, request):
        self.prompt_count += 1
        from dataclasses import replace
        from .credential_store import CredentialScope
        scope = CredentialScope(self.endpoint, request.account) if self.store is not None else None
        supported = self.store_support.get(request.account, False)
        generation = self.generation
        if scope is not None and request.account not in self.restore_attempts:
            self.restore_attempts.add(request.account)
            self.select(request.account, request.username)
            done, result = Event(), []
            self._queue('load', scope, request.username, generation=generation, done=done, result=result)
            while not done.wait(.1):
                if self.closing or self.stopping.is_set():
                    return None
            with self.condition:
                if result and generation == self.generation and not self.closing and not self.stopping.is_set():
                    loaded = result[0]
                    supported = loaded.status in {'loaded', 'missing'}
                    self.store_support[request.account] = supported
                    selected = request.username or loaded.username
                    self.select(request.account, selected)
                    self._status(request.account, selected, loaded.status, loaded.message)
                    if loaded.status in {'loaded', 'missing'} and request.need_username and not request.need_password and selected:
                        return CredentialReply(selected, '')
                    if loaded.status == 'loaded' and (not request.username or request.username == loaded.username):
                        if request.need_password:
                            self.restored = True
                            self.emit('saved_login_restored', {})
                            return CredentialReply(selected, loaded.password)
                    if request.need_username and selected:
                        request = replace(request, username=selected)
        with self.condition:
            if self.closing or self.stopping.is_set():
                return None
            self.request_id = uuid4().hex
            self.answered = False
            self.request = request
            self.request_generation = generation
            self.request_supported = supported
            tries = {}
            if self.tries_left and request.need_password:
                tries = dict(tries_left=self.tries_left)
                if self.tries_left < SIGN_IN_TRIES:
                    tries['refused'] = True
                    if request.need_username and not request.username:
                        request = self.request = replace(request, username=self.typed_username)
            self.emit('credentials_required', dict(asdict(request), request_id=self.request_id,
                      store_supported=supported and request.need_password, **tries))
            while not self.answered and not self.closing and not self.stopping.is_set():
                self.condition.wait(.1)
            reply = self.reply if self.answered else None
            self.request_id = None
            self.reply = None
            return reply

    def answer(self, request_id, reply, remember=False):
        with self.condition:
            if self.closing or request_id != self.request_id or self.answered:
                return
            self.reply = None if reply is None else CredentialReply(**reply)
            if self.reply is not None and self.request.need_password:
                self.typed_count += 1
                self.typed_username = self.reply.username.strip() if self.request.need_username else self.request.username
            if self.reply is not None and self.store is not None:
                username = self.reply.username.strip() if self.request.need_username else self.request.username
                from .credential_store import CredentialScope
                scope = CredentialScope(self.endpoint, self.request.account)
                self.identity = (scope, username)
                if (remember and self.request_supported and self.request.need_password and self.reply.password
                        and self.request_generation == self.generation):
                    self.pending_save = (scope, username, self.reply.password, self.generation)
            self.answered = True
            self.condition.notify_all()

    def sign_in_begins(self, tries):
        """A lookup resolves its scope: a password asked for from now on is checked there, ``tries`` times at most."""
        with self.condition:
            self.tries_left = tries

    def sign_in_refused(self, tries_left):
        """Infoblox refused the password just typed and the lookup asks again: it is never saved."""
        with self.condition:
            self.pending_save = None
            self.tries_left = tries_left

    def sign_in_settled(self, checked):
        """The sign-in of a lookup's scope is over; ``checked``: a typed password was used and not refused."""
        with self.condition:
            self.tries_left = 0
            if checked and not self.closing and not self.stopping.is_set():
                self.emit('credentials_checked', {})

    def cancel(self):
        with self.condition:
            self.vault_stop.cancel_active()
            self.reply = None
            self.answered = True
            self.condition.notify_all()

    def close(self):
        """Permanently reject new prompts while allowing ordinary work to drain."""
        with self.condition:
            self.closing = True
            self.vault_stop.shutdown.set()
            self.reply = None
            self.answered = True
            self.condition.notify_all()

    def fail(self, code, message):
        raise AuthenticationRequired(code, message)


def prepare_result(module, ctx, lookup, malformed, misses, scope):
    from cn_tool.modules.subnet_request import _cache_key, _view_of
    from dataclasses import replace
    groups = []
    summary = module.lookup_sections(ctx, lookup, misses=misses, fallback_view=scope.requested)['subnets']
    for network, originals in lookup.grouped.items():
        identity = uuid4().hex
        single = replace(lookup, grouped={network: originals}, containers=[], coverage_warnings=[])
        sections = module.lookup_sections(ctx, single)
        tables = {name: rows for name, rows in sections.items() if name not in {'subnets', 'child containers', 'warnings'}}
        groups.append(dict(id=identity, network=str(network), network_view=_view_of(network),
                           original_inputs=originals, tables=tables,
                           warnings=lookup.warnings.get(_cache_key(network), []),
                           unconfirmed=lookup.is_unconfirmed(network)))
    for row, group in zip(summary, groups):
        row['id'] = group['id']
    for index, row in enumerate(summary):
        row['__row'] = row.get('id', f'miss-{index}')
    # Whether the run knew which network views it searched: the Subnets page lists unused addresses only when it
    # did. ``listed`` reads the view list the lookup already holds, so this sends no request; a stopped lookup
    # lists nothing, so it never asks (an early Stop may hold no view list, and asking would send one).
    return dict(summary=summary, detail_groups=groups, containers=lookup.containers,
                input_errors=dict(malformed, **lookup.resolution_errors), invalid_inputs=dict(malformed),
                resolution_errors=dict(lookup.resolution_errors), misses=misses, stopped=lookup.stopped,
                coverage_warnings=lookup.coverage_warnings,
                views_readable=not lookup.inputs or (not lookup.stopped and scope.listed()))


def classify_lookup_outcome(result: dict) -> dict:
    """Classify stopped, partial, matched, lookup error, invalid, then no match."""
    groups = result.get('detail_groups', [])
    containers = result.get('containers', [])
    invalid = result.get('invalid_inputs', {})
    errors = result.get('resolution_errors', {})
    misses = result.get('misses', [])
    warnings = [warning for group in groups for warning in group.get('warnings', [])]
    coverage = [row['warning'] for row in result.get('coverage_warnings', [])]
    stopped = bool(result.get('stopped', False))
    if stopped:
        kind = 'stopped'
    elif groups or containers:
        kind = 'partial' if invalid or errors or misses or warnings or coverage else 'matched'
    elif errors:
        kind = 'lookup_error'
    elif invalid and not misses:
        kind = 'invalid'
    else:
        kind = 'no_match'
    messages = {'stopped': 'Lookup stopped.', 'partial': 'Lookup completed with diagnostics.',
                'matched': 'Lookup completed.', 'lookup_error': 'Lookup could not resolve inputs.',
                'invalid': 'Inputs are invalid.', 'no_match': 'No matching subnets.'}
    return dict(kind=kind, message=messages[kind], matched_count=len(groups),
                invalid_count=len(invalid), resolution_error_count=len(errors),
                miss_count=len(misses), warning_count=len(warnings) + len(coverage), stopped=stopped,
                details=dict(invalid_inputs=invalid, resolution_errors=errors, misses=misses,
                             warnings=warnings, coverage_warnings=coverage, container_count=len(containers)))


def _is_address(text) -> bool:
    from ipaddress import ip_address
    try:
        ip_address(text)
    except ValueError:
        return False
    return True


def classify_ip_lookup_outcome(result: dict) -> dict:
    from ipaddress import ip_address
    def canonical(values):
        return {str(ip_address(value)) for value in values}
    rows = result['rows']
    invalid, errors, misses, warnings = (result[key] for key in
                                         ('invalid_inputs', 'lookup_errors', 'misses', 'warnings'))
    matched = canonical(result['matched_ips'])
    failed = canonical(errors) - matched
    missing = canonical(misses) - matched - failed
    # a warning about the run as a whole (the comments an account may not read) names no address
    warned = (canonical(row['object'] for row in warnings if _is_address(row['object']))
              | {row['object'] for row in warnings if not _is_address(row['object'])})
    stopped = bool(result['stopped'])
    if stopped:
        kind = 'stopped'
    elif rows:
        kind = 'partial' if invalid or errors or misses or warnings else 'matched'
    elif errors:
        kind = 'lookup_error'
    elif invalid:
        kind = 'invalid'
    else:
        kind = 'no_match'
    messages = {'stopped': 'Lookup stopped.', 'partial': 'Lookup completed with diagnostics.',
                'matched': 'Lookup completed.', 'lookup_error': 'Lookup could not resolve inputs.',
                'invalid': 'Inputs are invalid.', 'no_match': 'No matching IP addresses.'}
    return dict(kind=kind, message=messages[kind], matched_count=len(matched), invalid_count=len(invalid),
                resolution_error_count=len(failed), miss_count=len(missing), warning_count=len(warned),
                stopped=stopped, details=dict(invalid_inputs=invalid, lookup_errors=errors, misses=misses,
                warnings=warnings, cancelled_ips=result['cancelled_ips'], unattempted_ips=result['unattempted_ips'],
                ptr_not_checked=result['ptr_not_checked'], input_aliases=result.get('input_aliases', {})))


def perform_ip_lookup(runtime, module, scope, inputs, control):
    from cn_tool.modules.ip_request import prepare_ip_inputs, _comment_warnings, _ptr_warnings, _publish_stats
    prepared = prepare_ip_inputs(runtime.ctx, inputs)
    module.execute_hook('pre_run', runtime.ctx, None)
    try:
        lookup = module.collect_lookup(runtime.ctx, prepared, scope, control=control)
        lookup.stopped = lookup.stopped or control.stop.is_set()
        result = dict(rows=lookup.rows, invalid_inputs=prepared.invalid,
                      lookup_errors={original: lookup.failed_ips[key] for original, key in prepared.keys.items()
                                     if key in lookup.failed_ips},
                      misses=lookup.misses,
                      warnings=_ptr_warnings(lookup.ptr_failures)
                      + _comment_warnings(lookup.comment_failures, lookup.comment_notes),
                      matched_ips=[ip for ip in lookup.completed_ips if ip in lookup.processed_data_by_ip],
                      input_aliases={ip: [original for original, key in prepared.keys.items() if key == ip]
                                     for ip in prepared.ip_addresses},
                      cancelled_ips=lookup.cancelled_ips, unattempted_ips=lookup.unattempted_ips,
                      ptr_not_checked=lookup.ptr_not_checked, stopped=lookup.stopped)
        report = {'status': 'idle', 'state': 'idle', 'filename': '', 'message': 'Stopped lookup was not saved.'}
        if not lookup.stopped:
            if runtime.ctx.cfg.get('report_auto_save'):
                control.progress('saving report')
            with report_turn(control) as turn:  # one saver at a time: the counters of the report are global
                if not turn or control.stop.is_set():
                    lookup.stopped = result['stopped'] = True
                    return result, report
                report = finish_ip_lookup_report(runtime.ctx, module, lookup)
            if prepared.ip_addresses:
                _publish_stats(runtime.ctx, len(prepared.keys), prepared.ip_addresses,
                               lookup.processed_data_by_ip, lookup.rows)
        return result, report
    finally:
        module.execute_hook('post_run', runtime.ctx, None)


def run_ip_lookup(runtime, module, scope, inputs, control):
    from cn_tool.main import _run_tracked
    def outcome(pair):
        result, report = pair
        if result['stopped']:
            return 'interrupted'
        return 'failed' if report.get('status') == 'failed' else 'completed'
    return _run_tracked(runtime.ctx, module,
                        lambda: perform_ip_lookup(runtime, module, scope, inputs, control), outcome=outcome)


def report_state_for_context(ctx, report):
    """Return path-free report metadata and current workbook availability."""
    report_file = ctx.cfg.get('report_file')
    state = report.get('state', report.get('status', 'idle'))
    return dict(state=state, status=report.get('status', state),
                filename=Path(report_file).name if report_file else '',
                message=report.get('message', ''),
                available=bool(report_file and Path(report_file).is_file()),
                saved_for_attempt=state == 'saved')


def perform_lookup(runtime, module, scope, inputs, control):
    inputs = list(dict.fromkeys(item.strip() for item in inputs if item.strip()))
    problems = {item: module._network_problem(item) for item in inputs}
    malformed = {item: problem for item, problem in problems.items() if problem}
    candidates = [item for item in inputs if item not in malformed]
    misses = []
    def resolved(targets, errors, containers):
        found = {target.original_input for target in targets} | {row['container'] for row in containers}
        misses.extend(item for item in candidates if item not in found and item not in errors)
    module.execute_hook('pre_run', runtime.ctx, None)
    try:
        lookup = module.collect_lookup(runtime.ctx, candidates, scope, control=control, _on_resolved=resolved)
        # Cancel may arrive between the last scheduling boundary and presentation.
        lookup.stopped = lookup.stopped or control.stop.is_set()
        result = prepare_result(module, runtime.ctx, lookup, malformed, misses, scope)
        lookup.stopped = lookup.stopped or control.stop.is_set()
        result['stopped'] = lookup.stopped
        report = {'status': 'idle', 'state': 'idle', 'filename': '', 'message': 'Stopped lookup was not saved.'}
        if not lookup.stopped:
            if runtime.ctx.cfg.get('report_auto_save'):
                control.progress('saving report')
            with report_turn(control) as turn:  # one saver at a time: the counters of the report are global
                if not turn or control.stop.is_set():
                    lookup.stopped = result['stopped'] = True
                    return result, report
                report = finish_lookup_report(runtime.ctx, module, lookup)
            module._publish_stats(runtime.ctx, len(inputs), lookup.query_targets, list(lookup.grouped), lookup.subnet_data)
        return result, report
    finally:
        module.execute_hook('post_run', runtime.ctx, None)


def run_lookup(runtime, module, scope, inputs, control):
    """Use the terminal's shared statistics boundary exactly once per operation."""
    from cn_tool.main import _run_tracked
    def outcome(pair):
        result, report = pair
        if result['stopped']:
            return 'interrupted'
        return 'failed' if report.get('status') == 'failed' else 'completed'
    return _run_tracked(runtime.ctx, module,
                        lambda: perform_lookup(runtime, module, scope, inputs, control),
                        outcome=outcome)


def classify_ping_outcome(result, report):
    rows, invalid, errors = result['rows'], result['input_errors'], result['resolution_errors']
    probe_errors = report.get('probe_errors', 0)
    if report.get('operation_failed'):
        kind, message, probe_errors = 'lookup_error', report['operation_message'], 0
    elif report.get('probe_failed'):
        kind, message, probe_errors = 'lookup_error', report['message'], 0
    elif result['stopped']:
        kind, message = 'stopped', 'Ping stopped.'
    elif probe_errors:
        kind, message = 'partial', 'Ping completed with probe errors.'
    elif rows:
        kind, message = ('partial', 'Ping completed with diagnostics.') if invalid or errors else ('matched', 'Ping completed.')
    elif errors:
        kind, message = 'lookup_error', 'Ping could not resolve inputs.'
    else:
        kind, message = 'invalid', 'No valid targets to ping.'
    details = dict(unattempted=report.get('unattempted', []), attempted_incomplete=report.get('attempted_incomplete', []))
    if probe_errors:
        details['probe_errors'] = probe_errors
    return dict(kind=kind, message=message, matched_count=len(rows), invalid_count=len(invalid),
                resolution_error_count=len(errors), miss_count=0, warning_count=0, stopped=result['stopped'],
                details=details)


def mark_probe_errors(report, rows, tcp_ports):
    """Note the rows whose probe ended in error (the larger count of two looks: before and after the hook).

    The run is not saved to the report, but it is no report failure; with no row left to show, it is one.
    """
    from cn_tool.modules import bulk_ping
    count = max(report.get('probe_errors', 0), sum(1 for row in rows if bulk_ping._probe_failed(row, tcp_ports)))
    if count and rows:
        report.update(state='idle', status='idle', probe_errors=count,
                      message='Not saved to the report: a probe ended in error.')
    elif count:
        report.pop('probe_errors', None)
        report.update(state='failed', status='failed', probe_failed=True,
                      message='A Ping probe failed. Completed results remain available.')


def perform_ping_lookup(runtime, module, inputs, tcp_ports, control, partial=None):
    """``partial(batch, completed, total)``, when given, is called after each batch of hosts (ping_partial.sender)."""
    from cn_tool.modules import bulk_ping
    from cn_tool.utils.validation import parse_tcp_ports
    tcp_ports = parse_tcp_ports(','.join(str(port) for port in tcp_ports)) if tcp_ports else ()
    ctx = runtime.ctx
    rows, invalid, errors, hosts = [], [], [], []
    completed, attempted = set(), set()
    attempts_lock = Lock()
    def on_attempt(host):
        with attempts_lock:
            attempted.add(host)
    icmp = bulk_ping.shutil.which('ping') is not None
    report = dict(state='idle', status='idle', message='This ping was not saved.')
    result = dict(rows=rows, input_errors=invalid, resolution_errors=errors, stopped=False, icmp_available=icmp)
    module.execute_hook('pre_run', ctx, None)
    try:
        try:
            control.stage('validating')
            _, hosts = module._expand_targets((line.strip() for line in inputs if line.strip()),
                lambda target, reason: invalid.append(dict(object=target, reason=reason)),
                bulk_ping.MAX_TCP_HOSTS if tcp_ports else None)
            if not icmp and not tcp_ports:
                report.update(state='failed', status='failed', probe_failed=True, message=bulk_ping._PING_MISSING)
            else:
                control.stage('resolving')
                targets, unresolvable = module._address_targets(hosts, control=control)
                errors.extend(dict(object=name, reason=bulk_ping._NO_SUCH_HOST) for name in unresolvable)
                if not control.stop.is_set():
                    if targets:
                        control.stage('probing')
                    probes, _ = bulk_ping.probe_count(ctx, tcp=bool(tcp_ports))  # a note is logged only
                    for finished, batch in module._sweep(targets, ctx.logger, tcp_ports, icmp, control=control,
                                                         on_attempt=on_attempt, probes=probes):
                        completed.update(host for host, _ in finished)
                        rows.extend(batch)
                        control.counted_stage('probing', len(rows), len(targets))
                        if partial is not None:
                            partial(batch, len(rows), len(targets))
                mark_probe_errors(report, rows, tcp_ports)
                if not control.stop.is_set() and rows:
                    rows = module.execute_hook('process_data', ctx, rows)
                    result['rows'] = rows
        except OperationCancelled:
            pass
        except bulk_ping.PingUnavailableError:
            report.update(state='failed', status='failed', probe_failed=True, message=bulk_ping._PING_MISSING)
        except Exception:
            report.update(state='failed', status='failed', probe_failed=True,
                          message='Ping failed while probing targets. Completed results remain available.')
        if not report.get('probe_failed'):
            mark_probe_errors(report, rows, tcp_ports)
        result['stopped'] = control.stop.is_set()
        failed = {item['object'] for item in errors}
        report['attempted_incomplete'] = [host for host in hosts if host in attempted and host not in completed]
        report['unattempted'] = [host for host in hosts if host not in completed and host not in attempted and host not in failed]
        if not result['stopped'] and not report.get('probe_failed') and not report.get('probe_errors'):
            if rows and ctx.cfg.get('report_auto_save'):
                control.progress('saving report')
            with report_turn(control) as turn:
                if not turn or control.stop.is_set():
                    result['stopped'] = True
                else:
                    details = {key: report[key] for key in ('unattempted', 'attempted_incomplete')}
                    report = finish_ping_report(ctx, module, rows)
                    report.update(details)
        return result, report
    finally:
        try:
            module.execute_hook('post_run', ctx, None)
        except Exception:
            ctx.logger.exception('Ping post-run hook failed')
            report.update(operation_failed=True, operation_message='Ping post-run hook failed. Completed results remain available.')


def run_ping_lookup(runtime, module, inputs, tcp_ports, control, partial=None):
    from cn_tool.main import _run_tracked
    def outcome(pair):
        result, report = pair
        # A run with a probe error is still counted as failed, though its report is only withheld.
        return ('failed' if report.get('operation_failed') or report.get('status') == 'failed' or report.get('probe_errors')
                else 'interrupted' if result['stopped'] else 'completed')
    return _run_tracked(runtime.ctx, module,
        lambda: perform_ping_lookup(runtime, module, inputs, tcp_ports, control, partial), outcome=outcome)


def monitor_history_error(error):
    return 'Ping history is unavailable. Check its availability and permissions.' if error else ''


def _moment(value):
    """``value`` as a time the protocol takes (seconds since the epoch, up to ``MOMENT_MAX``); anything else is 0, none."""
    from .protocol import MOMENT_MAX
    return value if type(value) in (int, float) and 0 <= value <= MOMENT_MAX else 0


class MonitorLiveCache:
    """Latest complete round copied on the run thread and paged without SQLite."""
    def __init__(self, job_id, emit, logger=None):
        from .monitor_changes import ChangeFeed
        self.job_id, self.emit = job_id, emit
        self.feed = ChangeFeed()  # the job's change feed (plan 7.4), recorded in on_round under the lock
        self.logger, self.last_history_error = logger, None
        self.lock = Lock()
        self.run_id = None
        self.rows = ()
        self.blocks = None  # the run's grid blocks, built at its first round
        self.map_snapshot = None  # the Map view's copy of the tracker at the latest complete round
        self.rows_by_host = {}
        self.joined = {}  # the names joined to the latest round, kept between its pages (monitor_live_rows)
        self.recorded = names_history.RunNames()
        self.names_lock = Lock()  # orders a completed lookup against closure of the run's history writer
        self.names_closed = False
        # round_at: when the latest complete round started. next_at: when the next one is due, set only while the run
        # waits for it. Both are seconds since the epoch and 0 means none; a page counts down from them by itself.
        # hosts: the size of the run, 0 until it is known: what the first round probes, then the hosts of the latest
        # complete round. 'total' is 0 between two rounds, so a page opened then reads the size here.
        self.update = dict(lookup_type='monitor', run_id='', revision=0, stage='starting', completed=0, total=0,
                           current_rounds=0, earlier_rounds=0, skipped_slots=0, history_error='',
                           round_at=0, next_at=0, hosts=0, changes_seq=0)

    def on_started(self, run_id):
        with self.lock:
            self.run_id = run_id
            self.update['run_id'] = run_id
            update = dict(self.update)
        self.emit(update)

    def on_status(self, stage, completed, total):
        with self.lock:
            self.update.update(stage=stage, completed=completed, total=total)
            if stage != 'waiting':
                self.update['next_at'] = 0
            if stage == 'probing' and total and not self.update['revision']:
                self.update['hosts'] = total  # before the first complete round: what it probes
            update = dict(self.update)
        self.emit(update)

    def on_wait(self, until):
        """The next round is due at ``until``. Nothing is sent here: the ``waiting`` status that follows carries it."""
        with self.lock:
            self.update['next_at'] = _moment(until)

    def on_ended(self):
        """The run is over (stopped, finished or failed), so no round is due: say so if one was."""
        with self.lock:
            if not self.update['next_at']:
                return
            self.update['next_at'] = 0
            update = dict(self.update)
        self.emit(update)

    def on_round(self, run_id, revision, outcome):
        ports = tuple(outcome.request.ports)
        if outcome.store_error and outcome.store_error != self.last_history_error:
            if self.logger is not None:
                self.logger.error('Ping Monitor history: %s', outcome.store_error)
            self.last_history_error = outcome.store_error
        rows = tuple((str(row.get('Host', '')), str(row.get('Address', '')), str(row.get('Result') or 'unknown'),
                      tuple((port, str(row.get(f'TCP {port}') or 'unknown')) for port in ports))
                     for row in outcome.last_rows)
        # The Map view reads the tracker only here, on the thread that feeds it: later answers come from the copy.
        snapshot = None
        tracker = getattr(outcome, 'tracker', None)
        if tracker is not None:
            from . import monitor_map
            if self.blocks is None:
                self.blocks = tuple(outcome.request.blocks())
            snapshot = monitor_map.snapshot(self.blocks, tracker)
        round_at = _moment(getattr(tracker, 'last_round', None))
        with self.lock:
            if run_id != self.run_id or revision <= self.update['revision']:
                return
            self.rows = rows
            self.rows_by_host = {row[0]: row for row in rows} if snapshot is not None else {}
            if snapshot is not None:
                self.feed.record(revision, round_at, self.map_snapshot, snapshot, self.rows_by_host)
            self.map_snapshot = snapshot
            self.update.update(revision=revision, current_rounds=outcome.rounds, earlier_rounds=outcome.earlier,
                               skipped_slots=outcome.late, history_error=monitor_history_error(outcome.store_error),
                               round_at=round_at, next_at=0, hosts=len(rows), changes_seq=self.feed.last_seq)
            update = dict(self.update)
        self.emit(update)

    def _map_answer(self, query, name, answer):
        """A Map view answer under the live page's contract: ``answer(snapshot, rows by host)`` for the round asked
        for, ``expired`` for an older one, ``unavailable`` for another job or run (or a cell that does not exist)."""
        with self.lock:
            revision = self.update['revision']
            snapshot, rows = self.map_snapshot, self.rows_by_host
            run_id = self.run_id
        result = dict(query, current_revision=revision)
        result[name] = None
        if query['job_id'] != self.job_id or query['run_id'] != run_id:
            result['status'] = 'unavailable'
        elif query['revision'] != revision:
            result['status'] = 'expired'
        elif revision == 0:
            result['status'] = 'not_ready'
        else:
            result[name] = answer(snapshot, rows) if snapshot is not None else None
            result['status'] = 'ready' if result[name] is not None else 'unavailable'
        return result

    def changes(self, query):
        """``monitor_live_changes``: the run's entries after ``after``; not tied to a round, so it is never expired."""
        from .monitor_changes import unavailable
        answer = unavailable(query)
        with self.lock:
            if query['job_id'] == self.job_id and query['run_id'] == self.run_id:
                answer.update(entries=self.feed.since(query['after'], query['limit']), last_seq=self.feed.last_seq,
                              status='ready')
        return answer

    def map(self, query):
        from . import monitor_map
        return self._map_answer(query, 'map', lambda snapshot, _: monitor_map.map_payload(snapshot, query['show']))

    def host(self, query):
        from . import monitor_map
        return self._map_answer(query, 'host', lambda snapshot, rows: monitor_map.host_payload(
            snapshot, rows, query['block'], query['cell']))

    def page(self, query, names=None):
        """``monitor_live_page``: one page of the latest round (``monitor_live_rows.page``; ``names``: the session's
        names cache, joined for a query that asks for it)."""
        from .monitor_live_rows import page
        with self.lock:
            revision, rows, run_id = self.update['revision'], self.rows, self.run_id
        return page(rows, self.job_id, run_id, revision, query, names, self.joined)


class MonitorInputError(ValueError):
    """A safe, user-facing Monitor validation problem."""


def delete_monitor_history(ctx, action, run_id, request_id, *, ids=None):
    """Delete history with a thread-owned connection; retain committed results on cleanup failure."""
    from cn_tool.modules.ping_monitor import PingMonitorModule
    from cn_tool.utils.ping_store import DeletionTimedOut, PingStore
    module = PingMonitorModule()
    committed = False
    try:
        store = PingStore.open(module._history_path(ctx), write=True, create=False)
        if store is None:
            return 'missing', ''
        with store:
            guard = module._deletion_going_on
            if action in ('run', 'runs', 'rounds'):
                if action == 'run':
                    status = store.delete_run(run_id, request_id, going_on=guard)
                elif action == 'runs':
                    status = store.delete_runs(ids, request_id, going_on=guard)
                else:
                    status = store.delete_rounds(run_id, request_id, ids, going_on=guard)
                if status != 'deleted':
                    return status, ''
                committed = True
                if action != 'rounds':
                    store.sweep(vacuum=False)
            elif action in ('targets', 'all'):
                whole = action == 'all'
                deletion = (store.delete(None, going_on=guard, guard_all=True) if whole else
                            store.delete_targets(ids, going_on=guard))
                if deletion.going_on:
                    return 'running', ''
                committed = bool(deletion.requests)
                if not committed and (not whole or not store.has_leftovers()):
                    return 'missing', ''
                freed = store.sweep(vacuum=whole)
                if not committed and not freed:
                    return 'missing', ''
            else:
                return 'failed', 'Invalid monitor history selection.'
            return 'deleted', ''
    except DeletionTimedOut:
        message = ('This run is too large to delete within the safe database lock time. Nothing was deleted.'
                   if action == 'run' else 'The selection is too large to delete at once. Try fewer items.')
        return 'failed', message
    except Exception:
        if committed:
            return 'deleted', 'History was deleted, but cleanup could not finish.'
        return 'failed', 'Could not delete monitor history.'


def run_monitor_lookup(runtime, module, payload, control, observer):
    """Run an admitted Monitor without terminal or Infoblox resources."""
    import time
    from cn_tool.main import _run_tracked
    from cn_tool.modules import bulk_ping
    from cn_tool.modules.ping_monitor import RunPlan
    from .reports import finish_monitor_report

    def run():
        ports = tuple(payload['tcp_ports'])
        icmp = bulk_ping.shutil.which('ping') is not None
        if not icmp and not ports:
            raise MonitorInputError('Ping is unavailable; configure TCP ports or install ping.')
        invalid = []
        request = module._request((line.strip() for line in payload['inputs'] if line.strip()), ports,
                                  lambda target, reason: invalid.append((target, reason)))
        if request is None or invalid:
            raise MonitorInputError('Check the Monitor targets and try again.')
        duration = payload['duration_seconds']
        plan = RunPlan(every=payload['interval_seconds'], until=time.time() + duration if duration is not None else None,
                       icmp=icmp)
        started = False
        class Observer:
            def on_started(self, run_id):
                nonlocal started
                started = True
                module.execute_hook('pre_run', runtime.ctx, None)
                observer.on_started(run_id)
            def on_status(self, stage, completed, total):
                observer.on_status(stage, completed, total)
            def on_round(self, run_id, revision, outcome):
                observer.on_round(run_id, revision, outcome)
            def on_wait(self, until):
                observer.on_wait(until)
            def round_names(self, hosts, rows):
                return observer.recorded(hosts, rows)
            def round_names_context(self, hosts, rows):
                return observer.recorded.recording(hosts, rows)
        report = None
        try:
            try:
                outcome = module.track_controlled(runtime.ctx, request, plan, control, Observer())
            finally:
                names_views.close_monitor_names(runtime.ctx, observer)
                observer.on_ended()  # before the report is saved: a stopped run counts down to nothing
            if runtime.ctx.cfg.get('report_auto_save'):
                control.progress('saving report')
            with report_turn(control, honour_stop=False) as turn:  # a stopped Monitor still saves its rounds
                report = (asdict(finish_monitor_report(runtime.ctx, module, outcome)) if turn else
                          dict(state='idle', filename='', message='The Monitor was not saved: the session ended.'))
            report['status'] = report['state']
            return outcome, report
        finally:
            if started:
                try:
                    module.execute_hook('post_run', runtime.ctx, None)
                except Exception:
                    runtime.ctx.logger.exception('Ping Monitor post-run hook failed')
                    if report is not None:
                        report['hook_error'] = 'A Monitor post-run hook failed. Completed results remain available.'
    def status(pair):
        outcome, report = pair
        return ('failed' if outcome.probe_failed or outcome.store_error or report['status'] == 'failed' or report.get('hook_error')
                else 'interrupted' if outcome.stop_reason else 'completed')
    # Its own statistics handle: a Monitor will run beside a one-shot lookup (plan 5.8) and must not interrupt it.
    return _run_tracked(runtime.ctx, module, run, outcome=status, concurrent=True)


def mark_monitor_history_ownership(page, kind, active_job, cache_job, run_id):
    if kind not in ('runs', 'day_runs'):  # 'day_runs': the runs of a day (ping_series)
        return page
    return dict(page, items=[dict(item, owned=bool(active_job and active_job == cache_job and run_id
                                                   and item.get('id') == run_id)) for item in page['items']])


def classify_monitor_history_runs(page, kind):
    """Derive the display state without changing stored run rows."""
    if kind != 'runs':
        return page
    import socket
    import time
    from cn_tool.utils import oscompat
    from cn_tool.utils.ping_history import run_state

    now, this_host = time.time(), socket.gethostname()
    return dict(page, items=[dict(item, status=run_state(
        item['status'], heartbeat=item['heartbeat'], interval=item['interval'], host=item['host'], pid=item['pid'],
        now=now, this_host=this_host, pid_alive=oscompat.pid_exists)) for item in page['items']])

def worker_main(connection, stop, interrupt=None, config_search_connection=None, *, store_factory=None):
    """Importable Windows-spawn target. Only this thread reads from the pipe."""
    from .credential_store import NativeCredentialStore
    import tempfile

    from .config_demob import DemobPreviewVault
    demob_vault = DemobPreviewVault()
    write_lock = Lock()
    operation_lock = RLock()  # re-entrant: update_report takes it, also from code that holds it
    report_gate = ReportGate()
    # Plan 5.4: a Monitor and one one-shot job, each with its own thread, job, stop and saving flag (worker_slots).
    slots = {ONE_SHOT: Slot(ONE_SHOT), MONITOR: Slot(MONITOR)}
    oneshot, monitor = slots[ONE_SHOT], slots[MONITOR]
    names = names_views.Caches()  # what the names jobs of this session found (R4-08); emptied by a reload
    abandon = Event()  # the session is given up: a Monitor *waiting* for the report gate leaves without saving
    snapshot_stop = Event()
    report_delete_stop = Event()
    state = {'session': None, 'runtime': None, 'scope': None,
             'closing': False, 'initializing': False, 'initialization_failed': False, 'interrupted': False,
             'started': False,  # once a runtime has started, a later start failure is Setup required, never fatal
             'rebind': False,  # a reload asked for saved logins to follow the new settings; kept until a start succeeds
             'orphaned': False, 'ready': False, 'report': None,
             # Each slot is one independently bounded (10,000 rows / 8 MiB) completed search.
             'config_cache': {'config_search': None, 'demob': None},
             'demob_preview_job': None, 'report_deleting': None, 'snapshot_active': False,
             'doctor': False}  # Check setup runs on the one-shot slot's thread (R4-09)
    def stop_jobs():
        """The session is given up (a closed pipe, an interrupt): both jobs stop, and nothing waits to save."""
        abandon.set()
        for slot in slots.values():
            slot.stop.set()
    def working():
        """A job in either slot, or one inside the report gate: report deletion and reload wait for both."""
        return any(slot.job is not None or slot.saving for slot in slots.values())
    def emit(kind, payload, job_id=None):
        try:
            with write_lock:
                connection.send_bytes(encode(envelope(state['session'], job_id, kind, payload)))
        except (OSError, EOFError):
            state['orphaned'] = True
            stop_jobs()
            snapshot_stop.set()
            report_delete_stop.set()
    # Credential prompts belong to the one-shot job: a Monitor asks for none.
    interaction = WorkerInteraction(lambda kind, payload: emit(kind, payload, oneshot.job), oneshot.stop)
    if interrupt is not None:
        def watch_for_interrupt():
            interrupt.wait()
            state['interrupted'] = True
            state['orphaned'] = True
            stop_jobs()
            snapshot_stop.set()
            report_delete_stop.set()
            interaction.close()
        Thread(target=watch_for_interrupt, daemon=True).start()

    def update_report(report):
        with operation_lock:
            current = state['report'] or {}
            if current.get('state') != 'deleted' or report['available']:
                state['report'] = report

    def report_delete_result(request, status, message):
        """Emit the one terminal reply of an accepted request; reading the workbook's metadata never prevents it."""
        runtime = state['runtime']
        report_file = runtime.ctx.cfg.get('report_file') if runtime is not None else None
        last_known = state['report'] or dict(state='idle', status='idle', filename='', message='',
                                             available=False, saved_for_attempt=False)
        if status in ('deleted', 'missing'):
            # The workbook is gone: nothing to probe, and nothing a probe could say would change this.
            report = dict(state='deleted', status='deleted', filename=Path(report_file).name if report_file else '',
                          message=message, available=False, saved_for_attempt=False)
            state['report'] = report
        elif runtime is None:
            report = dict(last_known)
        else:
            try:
                report = report_state_for_context(runtime.ctx, last_known)
            except Exception:
                # An unreadable directory must not cost the user the reply: keep what was known before.
                report = dict(last_known)
                message = (message + ' The availability of the report could not be checked.')[:512]
        emit('report_delete_result', dict(request_id=request['request_id'], status=status,
                                          message=message, report_state=report))

    def delete_report(request):
        from .reports import delete_report as delete
        try:
            deleted = delete(state['runtime'].ctx, report_delete_stop)
            status = 'deleted' if deleted else 'missing'
            message = 'Accumulated report deleted.' if deleted else 'No accumulated report exists.'
        except InterruptedError:
            status, message = 'cancelled', 'Report deletion cancelled because the session is closing.'
        except TimeoutError:
            status, message = 'busy', 'The report is busy. Try again when saving or downloading finishes.'
        except PermissionError:
            status, message = 'failed', 'Close the report if it is open in Excel or another program, and check its permissions, then try again.'
        except OSError:
            status, message = 'failed', 'Could not delete the report. Check its directory and permissions, then try again.'
        except Exception:
            status, message = 'failed', 'Could not delete the report. Try again.'
        # Publish completion before releasing admission to the next producer.
        with operation_lock:
            try:
                report_delete_result(request, status, message)
            finally:
                state['report_deleting'] = None

    def emit_ready():
        from cn_tool.utils.config import no_config_file_found
        cfg = getattr(state['runtime'].ctx, 'cfg', {})
        configured = str(cfg.get('api_network_view') or '').strip()
        names.default = configured if configured and names_views.valid_view(configured) else None
        emit('ready', {'scope': '', 'username': '', 'network_view': names.default or '',
                       'report_warning': cfg.get('report_directory_warning', ''),
                       'report_state': state['report'],
                       'infoblox_configured': infoblox_configured(cfg),
                       'config_found': not no_config_file_found(cfg),
                       'omnibox': cfg.get('webui_omnibox') is True,
                       'monitor_names': cfg.get('webui_monitor_names') is True,
                       'site_code_pattern': ready_site_pattern(cfg)})

    def discard_runtime():
        """Close the runtime without exit actions (they belong to Quit); the next start opens one from the files."""
        from cn_tool.utils.cache import CacheManager
        runtime, state['runtime'] = state['runtime'], None
        if runtime is None:
            return
        try:
            abort_initialization(runtime.ctx, exit_code=0)
        except Exception:
            pass  # the old runtime is gone either way; the new one starts from the files
        runtime.closed = True
        names.clear()
        CacheManager._instance = None  # closed above: the new runtime opens its own, in its configured directory

    def reload_config(payload):
        """Close the runtime, then start one from the files again."""
        discard_runtime()
        state['rebind'] = True  # survives a failed reload: Retry setup's successful start rebinds then
        initialize(payload, reloading=True)

    def initialize(payload, reloading=False):
        try:
            if state['runtime'] is None:
                state['runtime'] = RuntimeSession.open(
                    config_file=Path(payload['config_file']) if payload['config_file'] else None,
                    interaction=interaction)
            runtime = state['runtime']
            endpoint = str(runtime.ctx.cfg.get('api_endpoint') or '')
            if interaction.store is None:
                interaction.bind(endpoint, (store_factory or NativeCredentialStore)(interaction.vault_stop))
            elif state['rebind']:
                interaction.rebind(endpoint)
            state['rebind'] = False
            cfg = getattr(runtime.ctx, 'cfg', {})
            report = report_state_for_context(runtime.ctx, {'state': 'idle' if cfg.get('report_auto_save') else 'off'})
            with operation_lock:
                state['report'] = report
            refresh_history_context()
            # Ready only now: a failure above leaves the worker not ready, so Retry setup is admitted.
            state['ready'] = True
            state['initializing'] = False
            state['started'] = True
            emit_ready()
            if reloading:
                emit('reload_result', {'status': 'applied', 'message': ''})
        except (SetupRequired, AuthenticationRequired) as exc:
            interaction.discard()
            state['initializing'] = False
            message = exc.message
            if interaction.restored:
                message += ' To use a different login, forget saved credentials, then quit and relaunch.'
            emit('setup_required', {'message': message, 'code': exc.code})
            if reloading:
                emit('reload_result', {'status': 'failed', 'message': message[:512]})
        except Exception as exc:
            interaction.discard()
            state['initializing'] = False
            if reloading or state['started']:
                # After a first start (a reload, or Retry after one) Setup required keeps Retry setup; only a session
                # that never started ends here, as before.
                reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc.__class__.__name__
                message = (f'The settings could not be loaded ({reason}). Correct them in Settings, '
                           'then select Retry setup.')
                # A runtime that opened before the failure would be kept by Retry setup, which then never reads
                # the corrected files: close it, and Retry opens one again.
                discard_runtime()
                state['rebind'] = True
                emit('setup_required', {'message': message, 'code': 2})
                emit('reload_result', {'status': 'failed', 'message': message[:512]})
                return
            state['initialization_failed'] = True
            emit('error', {'message': 'Runtime initialization failed. Check the configured connection.'})

    def lookup(payload, job, slot, snapshot_thread=None):
        scope = None
        refused = Event()
        # A pending "remember me" belongs to the one-shot job: a Monitor's end must not drop it.
        discard = interaction.discard if slot is oneshot else (lambda: None)
        def rollback():
            if scope is not None:
                from cn_tool.utils import api
                ctx = state['runtime'].ctx
                ctx.username, ctx.password, ctx.infoblox_credentials, api.session.auth, ctx._webui_infoblox_account = scope._webui_previous
                if hasattr(scope, '_webui_previous_own_username'):
                    state['runtime']._webui_own_username = scope._webui_previous_own_username
                account = getattr(state['runtime'], '_webui_refused', None)
                if refused.is_set() and account is not None:
                    if ctx.infoblox_credentials is account and account.source == 'prompt':
                        ctx.infoblox_credentials = None
                        api.session.auth = None
                    elif (ctx.infoblox_credentials is None and
                          getattr(state['runtime'], '_webui_device_source', None) == 'prompt' and
                          (ctx.username, ctx.password) == (account.username, account.password)):
                        ctx.username = ctx.password = ''
                        ctx._webui_infoblox_account = None
                        api.session.auth = None
        def stopped():
            lookup_type = payload['lookup_type']
            if lookup_type in ('config_search', 'demob'):
                result = dict(status='stopped', total=0, errors=[], missing_nets=[])
                outcome = dict(kind='stopped', message='Search stopped before starting.', matched_count=0,
                               invalid_count=0, resolution_error_count=0, miss_count=0, warning_count=0,
                               stopped=True, details={})
            elif lookup_type == 'monitor':
                result = dict(run_id='', current_rounds=0, earlier_rounds=0, skipped_slots=0,
                              history_error='', probe_failed=False)
                outcome = dict(kind='stopped', message='Monitor stopped before starting.', matched_count=0,
                               invalid_count=0, resolution_error_count=0, miss_count=0, warning_count=0,
                               stopped=True, details={})
            elif lookup_type == 'ping':
                result = dict(rows=[], input_errors=[], resolution_errors=[], stopped=True, icmp_available=False)
                outcome = classify_ping_outcome(result, {})
            elif lookup_type == 'ip':
                result = dict(rows=[], invalid_inputs={}, lookup_errors={}, misses={}, warnings=[], matched_ips=[],
                              cancelled_ips=[], unattempted_ips=[], ptr_not_checked=[], stopped=True)
                outcome = classify_ip_lookup_outcome(result)
            elif lookup_type == 'names':
                result = names_lookup.stopped_result(payload)
                outcome = names_lookup.classify(result)
            elif lookup_type == 'descriptions':
                result = target_descriptions.stopped_result()
                outcome = target_descriptions.classify(result)
            else:
                result = dict(detail_groups=[], containers=[], stopped=True)
                outcome = classify_lookup_outcome(result)
            if lookup_type == 'views':
                result, outcome = {}, names_views.available_outcome(names, stopped=True)
            if lookup_type not in ('names', 'descriptions', 'views'):  # they save no report and say nothing about it
                report = report_state_for_context(state['runtime'].ctx, {
                    'state': 'idle', 'status': 'idle', 'message': 'Stopped lookup was not saved.'})
                update_report(report)
                emit('report_state', {'state': report, 'lookup_type': lookup_type}, job)
            slot.job = None
            emit('result', {'result': result, 'outcome': outcome, 'lookup_type': lookup_type}, job)
        try:
            while snapshot_thread is not None and snapshot_thread.is_alive():
                if slot.stop.wait(.05):
                    raise OperationCancelled()
            slot.waiting_snapshot = False
            if slot.stop.is_set():
                raise OperationCancelled()
            runtime = state['runtime']
            lookup_type = payload['lookup_type']
            if lookup_type in ('config_search', 'demob'):
                from cn_tool.modules.config_search import ConfigSearchModule
                module = next(m for m in runtime.modules.values() if type(m) is ConfigSearchModule)
            else:  # (a names job has no module: None)
                module = next((m for m in runtime.modules.values() if m.cli_name == lookup_type), None)
            def progress(stage):
                if stage == 'saving report':  # announced before the gate; slot.saving is set inside it (SlotGate)
                    with operation_lock:
                        report = dict(state['report'], state='saving', status='saving', message='Saving report.',
                                      saved_for_attempt=False)
                    emit('report_state', {'state': report, 'lookup_type': payload['lookup_type']}, job)
                emit('progress', {'stage': stage, 'lookup_type': payload['lookup_type']}, job)
            def counted(stage, completed, total):
                emit('progress', {'stage': stage, 'lookup_type': lookup_type,
                                  'completed': completed, 'total': total}, job)
            def gate_said(kind, message):
                with operation_lock:  # taken for a moment, never while the job waits for the gate
                    report = dict(state['report'], state=kind, status=kind, message=message, saved_for_attempt=False)
                emit('report_state', {'state': report, 'lookup_type': lookup_type}, job)
            gate = SlotGate(report_gate, slot, operation_lock,
                            on_wait=lambda: gate_said('waiting', 'Waiting to save the report.'),
                            on_enter=lambda: gate_said('saving', 'Saving report.'))
            control = GatedControl(slot.stop, progress, counted if lookup_type in ('ping', 'names') else None,
                                   report_gate=gate, abandon=abandon)
            if lookup_type == 'config_search' or (lookup_type == 'demob' and 'demob_scope' in payload):
                from .config_search import SearchOutcome, perform_config_search, perform_demob_search
                from cn_tool.utils.process_data import remove_duplicate_rows_sorted_by_col
                demob_scope = payload.get('demob_scope')
                search = (perform_demob_search(runtime, module, demob_scope, control, config_search_connection)
                          if demob_scope else perform_config_search(runtime, module, payload['inputs'], control, config_search_connection))
                from .reports import finish_config_search_report
                turn = ExitStack()  # the job's turn at the report gate lasts until the workbook is written
                def before_write():
                    if not turn.enter_context(report_turn(control)):  # outside operation_lock (report_gate)
                        return False
                    with operation_lock:
                        if slot.stop.is_set():  # Quit or a closed pipe since the gate was taken: not saving after all
                            slot.saving = False
                            return False
                        current = dict(state['report'], state='saving', status='saving', message='Saving report.',
                                       saved_for_attempt=False)
                        emit('report_state', {'state': current, 'lookup_type': lookup_type}, job)
                        emit('progress', {'stage': 'saving report', 'lookup_type': lookup_type}, job)
                        return True
                try:
                    report = asdict(finish_config_search_report(runtime.ctx, module, search, before_write=before_write,
                                                               site_search=bool(demob_scope), demob_scope=demob_scope)
                                    if demob_scope else finish_config_search_report(runtime.ctx, module, search, before_write=before_write))
                finally:
                    turn.close()
                with operation_lock:
                    if slot.stop.is_set() and not slot.saving and search.status == 'complete':
                        search = SearchOutcome('stopped', 'Search stopped.', errors=search.errors)
                    rows = remove_duplicate_rows_sorted_by_col(search.rows, 2) if search.status == 'complete' else []
                    rows = [[str(row[0]), row[1], row[2], row[3], row[4]] for row in rows]
                    spans = {}  # the child's spans of a row (a row is its five fields: a duplicate has the same spans)
                    for source, found in zip(search.rows, search.spans):
                        spans.setdefault((str(source[0]), *source[1:5]), found)
                    rows = [row + [spans[tuple(row)]] if spans.get(tuple(row)) else row for row in rows]
                    missing = [str(net)[:-3] if str(net).endswith('/32') else str(net)
                               for net in sorted(set(search.networks) - search.matched_nets)] if search.status == 'complete' else []
                    errors = [dict(line=error.line, reason=error.reason) for error in search.errors]
                    result = dict(status=search.status, total=len(rows), errors=errors, missing_nets=missing)
                    if search.status == 'complete':
                        state['config_cache'][lookup_type] = (job, rows)
                    kind = ('partial' if errors and rows else 'matched' if rows else 'no_match') if search.status == 'complete' else (
                        'invalid' if search.status == 'invalid' else 'stopped' if search.status == 'stopped' else 'lookup_error')
                    message = search.message or ('Search completed with invalid inputs.' if errors else
                                                  'Search completed.' if rows else 'No matches found.')
                    outcome = dict(kind=kind, message=message, matched_count=len(rows), invalid_count=len(errors),
                                   resolution_error_count=0, miss_count=len(missing), warning_count=0,
                                   stopped=search.status == 'stopped', details=dict(device_count=len({row[1] for row in rows})))
                    if demob_scope:
                        outcome['details'].update(discovery_status=demob_scope.status,
                                                  discovery_message=demob_scope.message,
                                                  notices=list(demob_scope.notices))
                        outcome['warning_count'] = len(demob_scope.notices) + int(demob_scope.status == 'partial_error')
                        if search.status == 'complete' and outcome['warning_count']:
                            outcome['kind'] = 'partial'
                            outcome['message'] = 'Search completed with incomplete subnet discovery.'
                    report = report_state_for_context(runtime.ctx, report)
                    update_report(report)
                    emit('report_state', {'state': report, 'lookup_type': lookup_type}, job)
                    slot.job = None
                    emit('result', {'result': result, 'outcome': outcome, 'lookup_type': lookup_type}, job)
                    return
            if lookup_type == 'monitor':
                from cn_tool.modules.bulk_ping import PingCleanupError
                from cn_tool.utils.ping_store import AlreadyRunning, StoreError
                try:
                    outcome, report = run_monitor_lookup(runtime, module, payload, control, slot.cache)
                except PingCleanupError:
                    slot.job = None
                    emit('error', {'lookup_type': 'monitor',
                                   'message': 'A Monitor probe could not be cleaned up. Check the application logs.'}, job)
                    return
                except AlreadyRunning:
                    slot.job = None
                    emit('error', {'lookup_type': 'monitor', 'message': 'These targets are already being monitored. View their history to follow the run.'}, job)
                    return
                except StoreError:
                    slot.job = None
                    emit('error', {'lookup_type': 'monitor', 'message': 'Could not open or update Ping history. Check its availability and permissions.'}, job)
                    return
                except MonitorInputError as exc:
                    slot.job = None
                    emit('error', {'lookup_type': 'monitor', 'message': str(exc)}, job)
                    return
                if outcome.store_error and outcome.store_error != slot.cache.last_history_error:
                    runtime.ctx.logger.error('Ping Monitor history: %s', outcome.store_error)
                result = dict(run_id=slot.cache.run_id or '', current_rounds=outcome.rounds,
                              earlier_rounds=outcome.earlier, skipped_slots=outcome.late,
                              history_error=monitor_history_error(outcome.store_error), probe_failed=outcome.probe_failed)
                stopped = bool(outcome.stop_reason)
                summary = dict(kind='lookup_error' if outcome.probe_failed else 'stopped' if stopped else 'matched',
                               message=('A Monitor probe failed.' if outcome.probe_failed else
                                        'Monitor stopped.' if stopped else 'Monitor finished.'),
                               matched_count=outcome.rounds,
                               invalid_count=0, resolution_error_count=len(outcome.unresolved - outcome.resolved),
                               miss_count=0, warning_count=int(bool(report.get('hook_error'))), stopped=stopped,
                               details={'hook_error': report['hook_error']} if report.get('hook_error') else {})
                report = report_state_for_context(runtime.ctx, report)
                update_report(report)
                emit('report_state', {'state': report, 'lookup_type': lookup_type}, job)
                slot.job = None
                emit('result', {'result': result, 'outcome': summary, 'lookup_type': lookup_type}, job)
                return
            if lookup_type == 'ping':
                result, report = run_ping_lookup(runtime, module, payload['inputs'], payload['tcp_ports'], control,
                                                 ping_partial.sender(emit, job))
                outcome = classify_ping_outcome(result, report)
                report = report_state_for_context(runtime.ctx, report)
                update_report(report)
                emit('report_state', {'state': report, 'lookup_type': lookup_type}, job)
                slot.job = None
                emit('result', {'result': result, 'outcome': outcome, 'lookup_type': lookup_type}, job)
                return
            names_job = (names_views.NamesJob(payload, names, monitor,
                                             lambda rid: names_history.saved_round(runtime.ctx, rid))
                         if lookup_type == 'names' else None)
            if names_job is not None and names_job.idle():
                result, outcome = names_job.finish(runtime.ctx)
                slot.job = None
                emit('result', {'result': result, 'outcome': outcome, 'lookup_type': lookup_type}, job)
                return
            described = target_descriptions.plan(runtime.ctx) if lookup_type == 'descriptions' else None
            if described is not None and not described.networks:  # no saved subnet (D-201): no sign-in, no request
                slot.job = None
                emit('result', {'result': described.result(), 'outcome': target_descriptions.classify(described.result()),
                                'lookup_type': lookup_type}, job)
                return
            budget = demob_vault.new_budget(control) if lookup_type == 'demob' else None
            view = names_views.view_arg(payload)
            scope_args = (budget,) if budget is not None else ()
            scope_kwargs = {} if view is names_views.CONFIGURED else {'view': view}
            scope = ensure_lookup_scope(runtime, interaction, control, *scope_args, **scope_kwargs)
            verified = Event()
            if scope._webui_verified:
                verified.set()
            def observe(result):
                if result.ok:
                    verified.set()
                if result.status_code == 401:
                    refused.set()
                    runtime._webui_refused = (runtime.ctx.infoblox_credentials or
                                               getattr(runtime.ctx, '_webui_infoblox_account', None))
                    if runtime._webui_refused is not None:
                        _remember_refusal(runtime, runtime._webui_refused)
            runtime.ctx._webui_request_observer = observe
            def publish_context():
                with operation_lock:
                    control.checkpoint()
                    emit('lookup_context', {'lookup_type': lookup_type, 'username': scope._webui_username,
                                            **names_views.publish(scope, runtime.ctx, names),
                                            'scope': scope.banner() or ('All network views' if not getattr(scope, '_webui_fallback', False)
                                                       else ('Network views cannot be listed; results are limited to this account’s access'
                                                             if lookup_type == 'demob' else
                                                             'View list unavailable; some searches use the default view'))}, job)
            if verified.is_set():
                publish_context()
            if lookup_type == 'demob':
                preview = demob_vault.preview(runtime.ctx, payload['site'], control=control,
                                              scope=scope, budget=budget)
                control.checkpoint()
                authenticated = verified.is_set() and not refused.is_set() and preview.status in {'ok', 'partial_error'}
                if not authenticated:
                    discard()
                    rollback()
                    demob_vault.invalidate()
                    preview.token = None
                    if refused.is_set() or not verified.is_set():
                        preview.status = 'error'
                        preview.message = 'Subnet lookup could not be authenticated.'
                        preview.notices = []
                        preview.row_count = 0
                public = asdict(preview)
                public.pop('rows')
                # Bound metadata independently of the retained preview pages.
                try:
                    encode(envelope(state['session'], job, 'demob_preview', public))
                except (ValueError, UnicodeError):
                    demob_vault.invalidate()
                    discard()
                    rollback()
                    authenticated = False
                    public = dict(site='', status='limit', message='Subnet lookup exceeds the preview limit.',
                                  notices=[], row_count=0, token=None)
                if authenticated and not scope._webui_verified:
                    publish_context()
                with operation_lock:
                    if slot.stop.is_set():
                        demob_vault.invalidate()
                        raise OperationCancelled()
                    if authenticated and public['status'] in {'ok', 'partial_error'}:
                        interaction.commit()
                    else:
                        discard()
                    state['demob_preview_job'] = job if public['token'] else None
                    slot.job = None
                    emit('demob_preview', public, job)
                return
            if lookup_type == 'names':  # R4-08: after the sign-in above; no module, no statistics, no report
                reader = names_describe.Reader()  # the Description: the comments of the objects at an address (issue 232)
                result, outcome = names_job.run(runtime.ctx, scope, control, reader, refused)
                report = {}
            elif lookup_type == 'views':
                result, report, outcome = {}, {}, names_views.available_outcome(names)
            elif lookup_type == 'descriptions':  # D-201: saved in the history file, no report
                result, report = target_descriptions.lookup(runtime.ctx, scope, described, control), {}
                outcome = target_descriptions.classify(result)
            else:
                runner = run_ip_lookup if lookup_type == 'ip' else run_lookup
                classifier = classify_ip_lookup_outcome if lookup_type == 'ip' else classify_lookup_outcome
                result, report = runner(runtime, module, scope, payload['inputs'], control)
                outcome = classifier(result)
            if not scope._webui_verified and verified.is_set() and not refused.is_set() and not result.get('stopped'):
                publish_context()
            if (verified.is_set() and not refused.is_set() and outcome['kind'] in {'matched', 'partial', 'no_match'}
                    and report.get('status', report.get('state')) != 'failed'):
                with operation_lock:
                    if not slot.stop.is_set():
                        interaction.commit()
                    else:
                        discard()
                        rollback()
            else:
                discard()
                rollback()
            if lookup_type not in ('names', 'descriptions', 'views'):
                report = report_state_for_context(runtime.ctx, report)
                update_report(report)
                emit('report_state', {'state': report, 'lookup_type': payload['lookup_type']}, job)
            slot.job = None
            emit('result', {'result': result, 'outcome': outcome, 'lookup_type': lookup_type}, job)
        except OperationCancelled:
            discard()
            rollback()
            stopped()
        except (SetupRequired, AuthenticationRequired) as exc:
            discard()
            rollback()
            if slot.stop.is_set() or (isinstance(exc, AuthenticationRequired) and not isinstance(exc, AuthenticationFailed)):
                stopped()
            else:
                slot.job = None
                emit('error', {'message': exc.message, 'lookup_type': payload['lookup_type'], 'sign_in_again': getattr(exc, 'sign_in_again', False)}, job)
        except Exception:
            discard()
            rollback()
            slot.job = None
            label = {'ip': 'IP', 'subnet': 'Subnet', 'ping': 'Ping', 'monitor': 'Monitor', 'config_search': 'Configuration', 'demob': 'Demobilization', 'names': 'Infoblox names',
                     'descriptions': 'Subnet descriptions', 'views': 'Network view'}[payload['lookup_type']]
            emit('error', {'message': f'{label} lookup failed. Check the configured connection.', 'lookup_type': payload['lookup_type']}, job)
        finally:
            runtime = state['runtime']
            if slot is oneshot and runtime is not None and hasattr(runtime.ctx, '_webui_request_observer'):
                del runtime.ctx._webui_request_observer
            slot.ended()

    def report_snapshot(payload):
        try:
            path = snapshot_report(state['runtime'].ctx, Path(report_directory.name), snapshot_stop)
            result = {'request_id': payload['request_id'], 'path': str(path),
                      'filename': Path(state['runtime'].ctx.cfg.get('report_file', path)).name}
        except Exception:
            result = {'request_id': payload['request_id'], 'error': 'Could not prepare report download.'}
        with operation_lock:
            try:
                emit('report_snapshot', result)
            finally:
                state['snapshot_active'] = False

    history_queue = Queue(maxsize=8)
    # The whole-history fold of Show Available can take long: it reads on a thread of its own, so that the other
    # history queries stay quick. The same thread writes the Unseen download.
    coverage_queue = Queue(maxsize=2)
    history_stopped = Event()
    history_thread = None
    coverage_thread = None
    delete_thread = None
    delete_ids = set()
    from types import SimpleNamespace
    # One context for both readers, refreshed by every start and reload: a reloaded [ping] history_file is the one
    # they read next (the coverage fold of the old file is dropped with it).
    shared_history = SimpleNamespace(cfg={'ping_history_file': None}, logger=None)
    coverage_extra = dict(cache={}, stop=history_stopped.is_set)
    from cn_tool.utils.ping_tally import TallyCache  # the saved targets' counts, kept between pages (D-201)
    history_extra = dict(tallies=TallyCache(), stop=history_stopped.is_set)
    def refresh_history_context():
        ctx = state['runtime'].ctx
        history_file = ctx.cfg.get('ping_history_file')
        if history_file != shared_history.cfg['ping_history_file']:
            # A new cache, not a cleared one: a fold of the old file still running fills the dict it was given.
            coverage_extra['cache'] = {}
        # the logger is how ``read_monitor_history`` keeps the detail of a StoreError, which the browser is not told
        shared_history.cfg = {'ping_history_file': history_file}
        shared_history.logger = getattr(ctx, 'logger', None)
    def history_context():
        return shared_history
    def export_coverage(history_ctx, payload):
        from cn_tool.utils.ping_coverage import CoverageStopped
        try:
            path, filename = coverage_export(history_ctx, report_directory.name, payload['parent'], history_stopped.is_set)
            event = {'request_id': payload['request_id'], 'path': str(path), 'filename': filename}
        except CoverageStopped:
            return
        except CoverageExportRefused as refusal:
            event = {'request_id': payload['request_id'], 'error': str(refusal)}
        except Exception as error:
            logger = getattr(state['runtime'].ctx, 'logger', None)
            if logger is not None:
                logger.warning('Unseen download failed: %s', error)
            event = {'request_id': payload['request_id'], 'error': monitor_history_error(True)}
        with write_lock:
            if history_stopped.is_set():
                return
            try:
                connection.send_bytes(encode(envelope(state['session'], None, 'report_snapshot', event)))
            except (OSError, EOFError):
                state['orphaned'] = True
                stop_jobs()
    def read_history(history_ctx, session_id, source, extra=None):
        from cn_tool.utils.ping_history import read_monitor_history
        while True:
            payload = source.get()
            if payload is None or history_stopped.is_set():
                return
            if 'query_id' not in payload:  # a download, not a page
                export_coverage(history_ctx, payload)
                continue
            try:
                query = {key: payload[key] for key in ('kind', 'parent', 'cursor', 'limit', 'sort', 'descending', 'group', 'filter_field', 'filter_text', 'since', 'until', 'names', 'names_view') if key in payload}
                # a sorted list of saved targets is handed the counts' fold and the stop signal (D-201), a round's
                # current names the session's names (D-202); no other page
                given = (extra if extra is not None else history_extra if query['kind'] == 'requests' and 'sort' in query
                         else dict(current=names_history.current(names.peek(query.get('names_view', names.default))))
                         if query.get('names') == 'current' else None)
                page = read_monitor_history(history_ctx, query, **(given or {}))
                if history_stopped.is_set():
                    return
                cache = monitor.cache
                page = mark_monitor_history_ownership(page, query['kind'], monitor.job,
                                                      cache.job_id if cache else None, cache.run_id if cache else None)
                page = classify_monitor_history_runs(page, query['kind'])
                if (not isinstance(page.get('items'), list) or len(page['items']) > query['limit'] or
                        (query['kind'] == 'template' and (page.get('next_cursor') is not None or
                         len(page['items']) != (0 if page.get('error') else 1))) or
                        not all(valid_monitor_history_item(query['kind'], item) for item in page['items'])):
                    raise ValueError('Invalid history page')
            except Exception:
                page = dict(items=[], next_cursor=None, error='Could not read Ping history.')
            with write_lock:
                if history_stopped.is_set():
                    return
                try:
                    data = encode(envelope(session_id, None, 'monitor_history_result', dict(page, query_id=payload['query_id'])))
                except (ValueError, TypeError, OverflowError):
                    fallback = dict(items=[], next_cursor=None, error='Could not read Ping history.', query_id=payload['query_id'])
                    data = encode(envelope(session_id, None, 'monitor_history_result', fallback))
                try:
                    connection.send_bytes(data)
                except (OSError, EOFError):
                    state['orphaned'] = True
                    stop_jobs()
                    return

    report_delete_thread = None
    report_delete_ids = set()
    pending_snapshots = []
    snapshot_thread = None
    report_directory = tempfile.TemporaryDirectory(prefix='cn-web-report-')
    try:
        while not state['closing']:
            if stop.is_set() or state['orphaned']:
                state['orphaned'] = True
                break
            if not connection.poll(.05):
                if pending_snapshots and not state['report_deleting'] and (snapshot_thread is None or not snapshot_thread.is_alive()):
                    if not oneshot.busy():  # a Monitor does not hold a download back (plan 5.4)
                        payload = pending_snapshots.pop(0)
                        state['snapshot_active'] = True
                        snapshot_thread = Thread(target=report_snapshot, args=(payload,))
                        snapshot_thread.start()
                continue
            try:
                message = decode(connection.recv_bytes())
            except ValueError:
                continue
            if message['kind'] not in COMMANDS:
                continue
            if state['session'] is None:
                if message['kind'] != 'initialize':
                    continue
                state['session'] = message['session_id']
            if message['session_id'] != state['session']:
                continue
            kind, payload, job = message['kind'], message['payload'], message['job_id']
            busy = any(slot.busy() for slot in slots.values())
            with operation_lock:
                deleting_report = state['report_deleting']
            if kind == 'shutdown':
                demob_vault.invalidate()
                state['closing'] = True
                snapshot_stop.set()
                report_delete_stop.set()
                state['interrupted'] = state['interrupted'] or bool(payload.get('interrupted'))
                if state['interrupted']:
                    abandon.set()
                # Quit stops the Monitor and finishes an existing lookup, but releases blocked credentials.
                monitor.stop.set()
                if (state['interrupted'] or not state['ready'] or oneshot.job_type in ('config_search', 'demob', 'names', 'descriptions', 'views')
                        or oneshot.waiting_snapshot):
                    oneshot.stop.set()
                interaction.close()
            elif kind == 'delete_report':
                from cn_tool.utils.file_io import saves_in_progress
                request_id = payload['request_id']
                if request_id == deleting_report:
                    # The running request owns its one reply: a competing one would end the controller's wait early.
                    continue
                if request_id in report_delete_ids:
                    report_delete_result(payload, 'failed', 'This report deletion request was already handled.')
                elif len(report_delete_ids) >= 1024:
                    report_delete_result(payload, 'failed', 'Report deletion limit reached. Restart the application.')
                else:
                    # An ID that got any answer is spent: replaying a refused one later must not delete a fresh workbook.
                    report_delete_ids.add(request_id)
                    if (not state['ready'] or state['initializing'] or busy or working() or
                            saves_in_progress() or pending_snapshots or deleting_report or state['snapshot_active']):
                        report_delete_result(payload, 'busy', 'The report is busy. Try again when the current operation finishes.')
                    else:
                        if snapshot_thread is not None:
                            snapshot_thread.join()
                        if report_delete_thread is not None:
                            report_delete_thread.join()
                        with operation_lock:
                            state['report_deleting'] = request_id
                        report_delete_thread = Thread(target=delete_report, args=(payload,))
                        report_delete_thread.start()
            elif deleting_report and kind in {'lookup', 'demob_lookup', 'demob_confirm'}:
                lookup_type = payload['lookup_type'] if kind == 'lookup' else 'demob'
                emit('error', dict(lookup_type=lookup_type,
                                  message='Report deletion is in progress. Try again when it finishes.'), job)
            elif deleting_report and kind == 'snapshot_report':
                emit('report_snapshot', dict(request_id=payload['request_id'],
                                             error='Report deletion is in progress. Try again when it finishes.'))
            elif kind == 'cancel':
                with operation_lock:
                    slot = next((slot for slot in slots.values() if slot.job is not None and slot.job == job), None)
                    if slot is not None:  # only that slot stops (plan 5.4)
                        if slot is oneshot:
                            demob_vault.invalidate()
                        if not slot.saving:
                            slot.stop.set()
                            if slot is oneshot:
                                interaction.discard()
                                interaction.cancel()
                    elif job == state['demob_preview_job']:
                        demob_vault.invalidate()
                        state['demob_preview_job'] = None
            elif kind == 'demob_decline':
                demob_vault.invalidate()
                state['demob_preview_job'] = None
            elif kind == 'demob_page':
                from .config_demob import page_reserve
                options = {key: payload[key] for key in ('sort_by', 'descending', 'filter_by', 'filter_text') if key in payload}
                extra = dict(query_id=payload['query_id'], offset=payload['offset'], status='ready', **options)
                reserve = page_reserve(extra)
                page = demob_vault.page(payload['token'], offset=payload['offset'], limit=payload['limit'],
                                        include_metadata=True, reserve_bytes=reserve, **options)
                result = dict(query_id=payload['query_id'], offset=payload['offset'], rows=[], total=0,
                              next_offset=None, status='unavailable', columns=[], overall_total=0, **options)
                if page is not None:
                    result.update(rows=page.rows, total=page.total, next_offset=page.next_offset, status='ready',
                                  columns=page.columns, overall_total=page.overall_total)
                emit('demob_page_result', result)
            elif kind == 'monitor_delete' and state['ready']:
                if payload['query_id'] in delete_ids:
                    continue
                if len(delete_ids) >= 1024:
                    emit('monitor_delete_result', dict(query_id=payload['query_id'], status='failed',
                                                       warning='History deletion limit reached. Restart the application.'))
                    continue
                delete_ids.add(payload['query_id'])
                if delete_thread is not None and delete_thread.is_alive():
                    emit('monitor_delete_result', dict(query_id=payload['query_id'], status='failed',
                                                       warning='History deletion is busy. Try again.'))
                else:
                    def delete_history(request=payload):
                        try:
                            selected = {'ids': request['ids']} if 'ids' in request else {}
                            status, warning = delete_monitor_history(state['runtime'].ctx, request['action'],
                                                                      request['run_id'], request['request_id'], **selected)
                        except Exception:
                            status, warning = 'failed', 'Could not delete monitor history.'
                        emit('monitor_delete_result', dict(query_id=request['query_id'], status=status, warning=warning))
                    delete_thread = Thread(target=delete_history)
                    delete_thread.start()
            elif kind in {'monitor_history', 'monitor_coverage_export'} and state['ready']:
                covering = kind == 'monitor_coverage_export' or payload['kind'] == 'coverage'
                if covering and coverage_thread is None:
                    # One fold is kept between this thread's pages (read_monitor_history ``cache``); the stop signal
                    # ends a fold that Quit does not wait for.
                    coverage_thread = Thread(target=read_history, args=(
                        history_context(), state['session'], coverage_queue, coverage_extra), daemon=True)
                    coverage_thread.start()
                elif not covering and history_thread is None:
                    history_thread = Thread(target=read_history, daemon=True,
                                            args=(history_context(), state['session'], history_queue))
                    history_thread.start()
                try:
                    (coverage_queue if covering else history_queue).put_nowait(payload)
                except Full:
                    busy = 'History reader is busy. Try again.'
                    if kind == 'monitor_coverage_export':
                        emit('report_snapshot', {'request_id': payload['request_id'], 'error': busy})
                    else:
                        emit('monitor_history_result', dict(query_id=payload['query_id'], items=[], next_cursor=None,
                                                            error=busy))
            elif kind == 'config_search_page':
                cache = next((item for item in state['config_cache'].values()
                              if item is not None and item[0] == payload['job_id']), None)
                emit('config_search_page_result', config_search_page(cache[1] if cache else None, payload))
            elif kind == 'monitor_live_page':
                cache = monitor.cache
                if cache is None:
                    page = {key: payload[key] for key in ('job_id', 'run_id', 'revision', 'offset', 'query_id')}
                    page.update(rows=[], next_offset=None, status='unavailable', current_revision=0)
                else:
                    current = cache.recorded.names
                    page = cache.page(payload, current if current is not None else names.peek(names.default))
                emit('monitor_live_page_result', page)
            elif kind == 'monitor_live_changes':
                from .monitor_changes import unavailable
                cache = monitor.cache
                emit('monitor_live_changes_result', cache.changes(payload) if cache is not None else unavailable(payload))
            elif kind in ('monitor_live_map', 'monitor_live_host'):
                cache = monitor.cache
                name = kind.rsplit('_', 1)[1]
                if cache is None:
                    answer = dict(payload, status='unavailable', current_revision=0)
                    answer[name] = None
                else:
                    answer = getattr(cache, name)(payload)
                emit(kind + '_result', answer)
            elif kind == 'forget_credentials':
                interaction.forget()
            elif kind == 'doctor':  # Check setup (R4-09): on the one-shot slot's thread, as a lookup; a Monitor runs on
                if not state['ready'] or state['initializing'] or oneshot.job is not None or state['doctor']:
                    emit('doctor_result', doctor.refused(payload['request_id']))
                    continue
                if oneshot.busy():
                    oneshot.thread.join()  # the last job has answered and is only returning, as for a lookup
                state['doctor'] = True
                def check(request_id=payload['request_id']):
                    answer = doctor.failed(request_id)
                    try:
                        answer = doctor.answer(state['runtime'].ctx, request_id, state['runtime'])
                    except BaseException:  # the session must always get its answer, or it waits for it for ever
                        pass
                    finally:
                        state['doctor'] = False  # before the answer: a start sent on it is admitted, as after a lookup
                    try:
                        emit('doctor_result', answer)
                    except (ValueError, UnicodeError):  # an answer the protocol refuses: the failed one instead
                        emit('doctor_result', doctor.failed(request_id))
                oneshot.thread = Thread(target=check)
                oneshot.thread.start()
            elif kind == 'credentials_reply' and job is not None and job == oneshot.job:
                interaction.answer(payload['request_id'], payload['reply'], payload.get('remember', False))
            elif kind == 'snapshot_report' and state['runtime'] is not None:
                if len(pending_snapshots) < 8:
                    pending_snapshots.append(payload)
                else:
                    emit('report_snapshot', {'request_id': payload['request_id'],
                                             'error': 'Report downloads are busy. Try again.'})
            elif kind == 'reload_config':
                from cn_tool.utils.file_io import saves_in_progress
                for slot in slots.values():
                    if slot.busy() and state['ready'] and not state['initializing'] and slot.job is None and not state['doctor']:
                        # The last operation has sent its answer and is only returning: wait for it, as
                        # 'initialize' does, instead of refusing a reload sent the moment that answer arrived.
                        slot.thread.join(5)
                busy = any(slot.busy() for slot in slots.values())
                if (not state['ready'] or state['initializing'] or busy or working() or saves_in_progress() or
                        pending_snapshots or deleting_report or state['snapshot_active'] or
                        (delete_thread is not None and delete_thread.is_alive())):
                    if state['ready']:
                        emit_ready()  # refused: the session stays as it was (an error without a job would end it)
                    emit('reload_result', {'status': 'refused', 'message': 'The settings can be reloaded when no work '
                                           'is running. Try again when it finishes.'})
                else:
                    demob_vault.invalidate()
                    oneshot.stop.clear()
                    state['ready'] = False
                    state['initializing'] = True
                    oneshot.thread = Thread(target=reload_config, args=(payload,))  # the runtime's own work
                    oneshot.thread.start()
            elif kind == 'initialize' and not state['initializing'] and not state['ready']:
                for slot in slots.values():
                    if slot.busy():
                        slot.thread.join()
                oneshot.stop.clear()
                state['initializing'] = True
                oneshot.thread = Thread(target=initialize, args=(payload,))
                oneshot.thread.start()
            elif kind in {'lookup', 'demob_lookup', 'demob_confirm'} and state['ready']:
                slot = slots[slot_name(kind, payload)]
                if slot.job is not None or (slot is oneshot and state['doctor']):
                    # The controller refuses first; a command that still arrives (two tabs) gets its answer (5.5).
                    emit('error', {'lookup_type': payload['lookup_type'] if kind == 'lookup' else 'demob',
                                   'message': BUSY_MESSAGES[slot.name]}, job)
                    continue
                if kind == 'demob_confirm':
                    demob_scope = demob_vault.consume(payload['token'])
                    if demob_scope is None:
                        emit('error', {'lookup_type': 'demob', 'message': 'Preview is unavailable or expired.'}, job)
                        continue
                    state['demob_preview_job'] = None
                    payload = dict(lookup_type='demob', demob_scope=demob_scope)
                elif kind == 'demob_lookup':
                    state['demob_preview_job'] = None
                    demob_vault.invalidate()
                    payload = dict(lookup_type='demob', site=payload['site'])
                elif slot is not monitor and payload['lookup_type'] not in ('names', 'descriptions', 'views'):  # as a Monitor, they leave a preview alone
                    state['demob_preview_job'] = None
                    demob_vault.invalidate()
                if slot.busy():
                    slot.thread.join()
                slot.job = job
                slot.job_type = payload['lookup_type']
                if slot is monitor:
                    slot.cache = MonitorLiveCache(job, lambda update, job_id=job: emit('monitor_update', update, job_id),
                                                  state['runtime'].ctx.logger)
                slot.stop.clear()
                slot.waiting_snapshot = snapshot_thread is not None and snapshot_thread.is_alive()
                slot.thread = Thread(target=lookup, args=(payload, job, slot, snapshot_thread))
                slot.thread.start()
    except KeyboardInterrupt:
        state['interrupted'] = True
        state['orphaned'] = True
    except (EOFError, OSError):
        state['orphaned'] = True
    finally:
        demob_vault.invalidate()
        snapshot_stop.set()
        report_delete_stop.set()
        for payload in pending_snapshots:
            emit('report_snapshot', {'request_id': payload['request_id'],
                                     'error': 'Report download cancelled because the session is closing.'})
        if state['interrupted'] or (interrupt is not None and interrupt.is_set()):
            state['interrupted'] = True
            state['orphaned'] = True
        if state['orphaned']:
            stop_jobs()
        with write_lock:
            history_stopped.set()
        interaction.close()
        for slot in slots.values():  # both jobs end, and save, before the runtime closes (exit actions run once)
            if slot.thread is not None:
                slot.thread.join()
        state['config_cache'].clear()
        if config_search_connection is not None:
            try:
                config_search_connection.close()
            except OSError:
                pass
        if report_delete_thread is not None:
            report_delete_thread.join()
        if snapshot_thread is not None:
            snapshot_thread.join()
        if delete_thread is not None:
            delete_thread.join()
        for reader, waiting in ((history_thread, history_queue), (coverage_thread, coverage_queue)):
            if reader is not None:
                while True:
                    try:
                        waiting.get_nowait()
                    except Empty:
                        break
                waiting.put_nowait(None)
        interaction.close_store()
        runtime = state['runtime']
        if runtime is not None:
            if state['interrupted'] or (interrupt is not None and interrupt.is_set()):
                abort_initialization(runtime.ctx, exit_code=130)
            elif state['orphaned'] or state['initialization_failed']:
                abort_initialization(runtime.ctx)
            else:
                runtime.close()
        if state['session'] is not None:
            emit('closed', {})
        connection.close()
        report_directory.cleanup()
