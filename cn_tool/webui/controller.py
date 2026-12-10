"""One reconnectable presentation state per application instance."""
from copy import deepcopy
from dataclasses import dataclass, field, replace
import multiprocessing
from threading import RLock, Thread
from time import monotonic, time
from uuid import uuid4

from . import doctor, names_lookup, names_views, ping_compare, target_sets, texts
from .protocol import CHANGES_PAGE_MAX, PING_PARTIAL_BYTES_MAX, PING_ROWS_MAX, SEQ_MAX, SERIES_KINDS, decode, encode, envelope, validate, valid_monitor_history_item


def _remove_file(path):
    """Remove a temporary download the worker prepared; one that is already gone, or locked, is not an error here."""
    from pathlib import Path
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass


STALE_CONFIRMATION = 'The settings were reloaded since this was opened. Nothing was deleted.'
# The session can take a job (plan 5.2): a Monitor may start beside a one-shot job in any of these phases.
USABLE = frozenset({'ready', 'running', 'stopping', 'saving'})
# The tools that may run beside a Monitor (owner's answer to Q4: all five, one at a time). A narrower set would make
# the one-shot slot wait for the Monitor for the tools left out.
_DEFAULT_NAMES_VIEW = object()
ONE_SHOT_BESIDE_MONITOR = frozenset({'subnet', 'ip', 'ping', 'config_search', 'demob', 'names', 'descriptions', 'views'})
# The worker's own answer for a busy monitor slot (worker_slots.BUSY_MESSAGES; a test holds the two together).
MONITOR_BUSY = 'A Monitor is already running. Try again when it finishes.'


class ReportDeletionInProgress(RuntimeError):
    """Work refused only because a report deletion is running; the text is written for the user."""

    def __init__(self):
        super().__init__('Report deletion is in progress. Try again when it finishes.')


class NamesUnavailable(RuntimeError):
    """Infoblox names were asked for a result the session does not hold (R4-08): nothing was started."""

    def __init__(self):
        super().__init__('There is no result to look up Infoblox names for.')


class ResultsChanged(RuntimeError):
    """Clear results was asked for results that are no longer the ones the page drew; the text is for the user."""

    def __init__(self):
        from . import texts
        super().__init__(texts.NOT_CLEARED)


@dataclass
class SessionSnapshot:
    session_id: str
    phase: str = 'starting'
    active_job_id: object = None
    active_lookup_type: object = None
    # The running job's facts, both None when nothing runs: the wall clock at its submit (seconds since the epoch) and
    # a summary of what was asked: {'lines': n}; Ping and Monitor add 'tcp_ports', Monitor 'interval_seconds' and
    # 'duration_seconds'. Never the inputs themselves: a snapshot is copied for every tab, four times a second.
    active_started_at: object = None
    active_request: object = None
    results_by_type: dict = field(default_factory=lambda: {'subnet': None, 'ip': None, 'ping': None, 'monitor': None, 'config_search': None, 'demob': None})
    attempts_by_type: dict = field(default_factory=lambda: {'subnet': None, 'ip': None, 'ping': None, 'monitor': None, 'config_search': None, 'demob': None})
    demob_preview: object = None
    demob_discovery: object = None
    monitor_update: object = None
    progress_stage: str = ''
    progress_completed: object = None
    progress_total: object = None
    elapsed_seconds: float = 0
    result: object = None
    result_job_id: object = None
    latest_attempt_id: object = None
    latest_outcome: object = None
    latest_report_state: object = None
    report_state: object = None
    credential_request: object = None
    # True while Infoblox checks the password that the sign-in dialog was answered with: from the reply until the
    # worker says credentials_checked, asks again, or the job ends or is stopping. A flag: the reply is kept nowhere.
    sign_in_checking: bool = False
    credential_store: object = None
    saved_login_restored: bool = False
    error: object = None
    report_snapshot: object = None
    report_delete_pending: bool = False
    report_snapshot_pending: bool = False
    # How the latest reload_configuration ended: token, status ('pending', 'applied', 'refused', 'failed'), message.
    reload_result: object = None
    # One more for each reload or Retry setup sent: either can bring other settings. The History tab of every page
    # starts again (the history file may be another), and a deletion confirmed under an older generation is refused
    # (the workbook or history file may be another). No deletion can be confirmed until the session is ready again.
    config_generation: int = 0
    scope: str = ''
    username: str = ''
    report_warning: str = ''
    # What the worker's last ready event said about the settings: whether an Infoblox API endpoint is set and
    # Infoblox is on, and whether any configuration file was read. None until the first ready, and again while no
    # runtime is open (setup_required).
    infoblox_configured: object = None
    config_found: object = None
    # The optional Start box (R4-04): whether ``[webui] omnibox`` is on, and ``[site] code_pattern`` for its site rule.
    omnibox: bool = False
    site_code_pattern: str = ''
    # The monitor slot (plan 5.3, R3-03): the running Monitor's job, its phase ('idle', 'running', 'stopping',
    # 'saving'), its start (wall clock) and the summary of what it was asked. ``phase`` and the ``active_*`` fields
    # above are the one-shot slot's: a Monitor alone leaves ``phase`` at 'ready'.
    monitor_job_id: object = None
    monitor_phase: str = 'idle'
    monitor_started_at: object = None
    monitor_request: object = None
    # A job whose phase is 'saving' may be waiting for the report gate behind the other slot's save (plan 5.9): the
    # worker said `waiting` and has not said `saving` since. One flag for each slot; a one-shot job can be stopped
    # while it waits (it leaves unsaved), a Monitor never (it saves whatever it is told).
    save_waiting: bool = False
    monitor_save_waiting: bool = False
    # The Monitor has said that it saves its report (`saving` or `waiting`), until its job ends. A stopped Monitor
    # keeps the phase 'stopping' while it saves, so this is what tells its last probes from its save.
    monitor_saving: bool = False
    # Check setup (R4-09): a run of the checks of cn doctor is on its way (it holds the one-shot slot), and the latest
    # answer: {request_id, status, message, checks, checked_at (wall clock), generation (config_generation when asked)}.
    doctor_pending: bool = False
    doctor_report: object = None
    doctor_started_at: object = None  # wall clock of the run on its way: the page's elapsed time
    # Infoblox names (R4-08): moves when a names job starts or ends; what it found is read with
    # SessionController.names() and names_state(), never from a snapshot.
    names_revision: int = 0
    network_views: tuple | None = None
    configured_view: str = ''
    default_view: str | None = None
    monitor_names: bool | None = None
    monitor_names_view: str | None = None
    views_outcome: dict | None = None

    @property
    def quiet(self):
        """Nothing runs and nothing waits on the workbook: the session is ``ready``, neither slot holds a job and no
        report deletion or download is pending. The gate of Delete report and of reloading the settings (plan 5.3).
        Computed: never stored, copied or sent."""
        return (self.phase == 'ready' and not self.active_job_id and not self.monitor_job_id
                and not self.report_delete_pending and not self.report_snapshot_pending)


@dataclass
class PageSnapshot:
    state: SessionSnapshot
    result_revision: int
    attempt_revision: int
    result_changed: bool
    attempt_changed: bool
    result_job_id: object
    result: object
    attempt_job_id: object
    outcome: object
    attempt_result: object
    attempt_report_state: object
    # The page's latest attempt: {'started_at', 'ended_at', 'request'} (wall clock; 'ended_at' is None while it runs;
    # 'request' is the summary that was SessionSnapshot.active_request), or None when the tool has not been used.
    attempt_meta: object = None


class SessionController:
    def __init__(self):
        self.session_id = uuid4().hex
        self._state = SessionSnapshot(self.session_id)
        self._lock = RLock()
        self._connection = self._process = self._stop = self._interrupt = None
        self._reader = None
        self._started_at = None
        self._config_file = None
        self._reload_token = 0
        self._reload_mode = None
        self._disconnected = False
        self._reader_finished = False
        self._sign_in_job = None  # the job whose typed password Infoblox is checking (sign_in_checking)
        self._delete_pending = None
        self._delete_abandoned = False
        self._delete_results = {}
        self._history_requests = {}
        self._history_pages = {}
        self._monitor_requests = {}
        self._monitor_pages = {}
        self._map_requests = {}  # the Map view's questions (the map and one cell), by query id
        self._map_answers = {}
        self._changes_requests = {}  # the change feed's questions (plan 7.4), by query id
        self._changes_answers = {}
        self._config_requests = {}
        self._config_pages = {}
        self._demob_requests = {}
        self._demob_pages = {}
        self._demob_expires = 0
        self._report_delete_request = None
        self._report_delete_abandoned = False
        self._report_delete_results = {}
        self._report_requests = set()
        # The workbook's own preparations: the CSV of Show Available is a request too, but it never reads the workbook.
        self._workbook_snapshots = set()
        self._report_paths = {}
        self._report_completions = {}
        self._report_streams = set()
        self._result_revisions = dict.fromkeys(('subnet', 'ip', 'ping', 'monitor', 'config_search', 'demob'), 0)
        self._attempt_revisions = dict.fromkeys(('subnet', 'ip', 'ping', 'monitor', 'config_search', 'demob'), 0)
        # What each tool was last asked, for last_request(): in memory only, in no snapshot.
        self._last_requests = {}
        # The last ten accepted requests of each tool with a Targets box, for recent_requests(): in memory only.
        self._recent = target_sets.Recents(clock=lambda: time())
        # The running Ping's rows so far (partial_result), for ping_partial(): never in a snapshot, which is copied
        # on every poll. Dropped when the job ends, however it ends, and when a job starts.
        self._ping_partial = None
        self._doctor_request = None  # the id of the Check setup run on its way (request_doctor), and its generation
        self._doctor_generation = 0
        # Infoblox names (R4-08): a copy of what the names jobs of this session found (the worker's cache is the
        # truth, and the Monitor's own), the names job that runs now, and how the last one of each tool ended.
        self._names = names_views.Caches()
        self._names_job = None
        self._names_last = {}
        self._ping_networks = {}  # the target networks of a Ping, by its job: a names job asks those by network
        # Get descriptions (ledger D-201): the job that runs now and how the last one ended (descriptions_state).
        self._descriptions_job = self._descriptions_last = None
        # Ping's run comparison (R4-06): the hosts that answered in the last complete run of each request, for
        # ping_previous(); memory only, never in a snapshot.
        self._ping_runs = ping_compare.Runs()

    def start(self, config_file=None, *, config_search_connection=None):
        from .worker_entry import worker_main
        with self._lock:
            if self._process is not None:
                raise RuntimeError('Session already started')
            self._config_file = str(config_file) if config_file else None
            context = multiprocessing.get_context('spawn')
            parent, child = context.Pipe()
            self._stop = context.Event()
            self._interrupt = context.Event()
            self._connection = parent
            self._process = context.Process(
                target=worker_main, args=(child, self._stop, self._interrupt, config_search_connection))
            try:
                self._process.start()
                child.close()
                self._reader = Thread(target=self._receive, daemon=True)
                self._reader.start()
                self._send('initialize', None, {'config_file': str(config_file) if config_file else None})
            except BaseException:
                # A Ctrl+C can interrupt any spawn boundary. Stop and join the child here because
                # its command loop cannot process a graceful shutdown before initialization.
                self._state.phase = 'closing'
                self._stop.set()
                try:
                    child.close()
                except OSError:
                    pass
                try:
                    self._connection.close()
                except OSError:
                    pass
                process = self._process
                if getattr(process, 'pid', None) is not None:
                    process.join(timeout=1)
                    if process.is_alive():
                        process.terminate()
                        process.join()
                if self._reader is None or not self._reader.is_alive():
                    self._reader_finished = True
                    self._disconnected = True
                    self._state.phase = 'closed'
                raise

    @property
    def config_file(self):
        """The ``-c FILE`` this session was started with, or None: the Settings page edits it, else ``~/.cn``."""
        return self._config_file

    def reload_configuration(self):
        """
        Read the configuration files again (Settings' "Use the new settings now", and Retry setup).

        In ``setup_required`` there is no runtime: this is ``retry_initialize``. In ``ready`` the worker closes the
        runtime without exit actions and opens a new one from the session's own files; only while nothing runs.
        """
        with self._lock:
            if self._state.phase == 'setup_required':
                self.retry_initialize()
                return self._reload_started('retry')
            if self._state.phase not in {'ready', 'running', 'stopping', 'saving'}:
                raise RuntimeError('The settings can be reloaded once the application has started.')
            if not self._state.quiet or self._workbook_snapshots:  # the set itself, as before: kept in step with the flag
                raise RuntimeError(texts.reload_refusal(self._state))
            if self._doctor_request is not None:
                raise RuntimeError(doctor.RUNNING)
            self._send('reload_config', None, {'config_file': self._config_file})
            self._names_forgotten()
            self._state.phase = 'starting'
            self._state.error = None
            self._state.config_generation += 1
            return self._reload_started('reload')

    def _reload_started(self, mode):
        """A token for the page that asked, and a pending result in the snapshot that every tab reads."""
        self._reload_token += 1
        self._reload_mode = mode
        self._state.reload_result = dict(token=self._reload_token, status='pending', message='')
        return self._reload_token

    def _reload_ended(self, status, message=''):
        if self._reload_mode is None:
            return
        self._reload_mode = None
        self._state.reload_result = dict(token=self._reload_token, status=status, message=message)
        if status == 'applied':  # a saved login is looked up again for the settings now in use
            self._state.saved_login_restored = False

    def retry_initialize(self):
        """Explicit retry after canceled credentials; retain this runtime and account."""
        with self._lock:
            if self._state.phase != 'setup_required':
                raise RuntimeError('Setup retry is unavailable')
            self._send('initialize', None, {'config_file': self._config_file})
            self._names_forgotten()
            self._state.phase = 'starting'
            self._state.error = None
            self._state.config_generation += 1  # the files are read again: confirmations opened before are stale

    def _send(self, kind, job_id, payload):
        if self._connection is None:
            raise RuntimeError('Session not started')
        try:
            self._connection.send_bytes(encode(envelope(self.session_id, job_id, kind, payload)))
        except (OSError, EOFError):
            with self._lock:
                self._clear_report_requests()
            raise

    def request_names(self, tool, job_id, *, refresh=False, addresses=None, view=None):
        """Look up the Infoblox names of the addresses of ``tool``'s result ('ping' or 'monitor'): a job of type
        ``names`` in the one-shot slot, which the user starts by ticking "Infoblox names" and by nothing else.

        For 'history' (ledger D-202) ``job_id`` is the id of a saved round (an int): the worker reads its addresses
        from the history file, and the job asks Infoblox for the current names of all of them (``refresh`` is
        implied); nothing is written to the history.

        ``job_id`` is the job of the result the page shows: a Ping's result, or a Monitor (running or ended) that has
        completed a round; ``NamesUnavailable`` when the session holds another or none. A Ping's addresses are chosen
        here (those that answered first, without the ones already known unless ``refresh``, at most one job's
        worth); a Monitor's are read by the worker from the latest round of that very job (the payload names it:
        another Monitor's addresses are never asked). ``addresses`` narrows the job to those of them the result
        holds, in the order given: the rows on screen, for **Refresh names**; without it the job takes the next
        addresses not yet known. Refused like any one-shot start while a lookup runs or the report is being
        deleted; a Monitor does not matter. Returns the job id, or None when a Ping has nothing left to ask
        (nothing is sent).

        The job's result changes no result, attempt, outcome or report state of any tool, however it ends. Its
        sign-in is the session's, though: once Infoblox has accepted the login (``lookup_context``), the user name
        and scope of the snapshot are that login's, and no tool's attempt offers "Sign in again" any more
        (``_signed_in``), exactly as after a sign-in on a lookup page."""
        if tool not in names_lookup.FOR:
            raise ValueError(f'No Infoblox names for: {tool!r}')
        with self._lock:
            if not self._one_shot_admitted('names'):
                raise self._lookup_refusal()
            inputs = []
            if tool == 'ping':
                cache = self._names.peek(self._names_key(view))
                held = self._state.results_by_type.get('ping')
                if not held or held.get('job_id') != job_id:
                    raise NamesUnavailable()
                pairs = names_lookup.ping_pairs(held['result'].get('rows') or [])
                if addresses is not None:  # only those the result holds, in the order they were given
                    up = {names_lookup.canonical(text): answered for text, answered in reversed(pairs)}
                    pairs = [(address, up[address]) for address in names_lookup.distinct(addresses) if address in up]
                # Every address the job may cover: the worker asks by network where a target network holds enough of
                # them, and one by one (at most 1,024, in this order) for the rest.
                inputs, later = names_lookup.choose(pairs, cache.known, refresh=refresh,
                                                    limit=names_lookup.COVER_MAX)
                # And the addresses whose description an earlier job left unknown (R4-08c): the worker answers their
                # names from its cache and reads the descriptions again.
                asked = set(inputs)
                undescribed = dict.fromkeys(address for address, _ in cache.pending(
                    names_lookup.distinct(text for text, _ in pairs)) if address not in asked)
                inputs = (inputs + list(undescribed))[:names_lookup.COVER_MAX]
                if not inputs:
                    return None
            elif tool == 'history':
                if type(job_id) is not int or not 1 <= job_id <= 2**63 - 1:
                    raise NamesUnavailable()
                later, refresh = 0, True  # "current names": every address is asked, whatever the session knows
            else:
                attempt = self._state.attempts_by_type.get('monitor') or {}
                if not (self._state.monitor_update or {}).get('revision') or attempt.get('job_id') != job_id:
                    raise NamesUnavailable()
                given = names_lookup.distinct(addresses or ())
                inputs, later = given[:names_lookup.COVER_MAX], max(0, len(given) - names_lookup.COVER_MAX)
            job = uuid4().hex
            payload = {'inputs': inputs, 'lookup_type': 'names', 'names_for': tool}
            if view is not None:
                payload['view'] = view
            if tool == 'monitor':
                payload['for_job'] = job_id
            elif tool == 'history':
                payload['for_round'] = job_id
            elif self._ping_networks.get(job_id):
                payload['networks'] = list(self._ping_networks[job_id])
            if refresh:
                payload['refresh'] = True
            self._send('lookup', job, payload)
            started = time()
            self._state.active_job_id = job
            self._state.active_lookup_type = 'names'
            self._state.active_started_at = started
            self._state.active_request = {'lines': len(inputs), 'names_for': tool}
            self._names_job = dict(job_id=job, names_for=tool, for_job_id=job_id, started_at=started, later=later, view=view)
            self._state.names_revision += 1
            self._state.phase = 'running'
            self._state.error = None
            self._state.progress_stage = ''
            self._state.progress_completed = self._state.progress_total = None
            self._state.elapsed_seconds = 0
            self._started_at = monotonic()
            return job

    def request_views(self, tool='ping'):
        """List Infoblox network views in the one-shot slot."""
        with self._lock:
            if not self._one_shot_admitted('views'):
                raise self._lookup_refusal()
            job = uuid4().hex
            self._send('lookup', job, {'inputs': [], 'lookup_type': 'views'})
            self._state.active_job_id, self._state.active_lookup_type = job, 'views'
            self._state.active_started_at, self._state.active_request = time(), {'lines': 0, 'names_for': tool}
            self._state.phase, self._state.error, self._state.progress_stage = 'running', None, ''
            self._state.progress_completed = self._state.progress_total = None
            self._state.elapsed_seconds = 0
            self._state.views_outcome = None
            self._started_at = monotonic()
            return job

    def request_descriptions(self):
        """Get descriptions (ledger D-201): a job of type ``descriptions`` in the one-shot slot, beside a Monitor as a
        names job is, that reads the Infoblox comment of every saved Monitor target's subnets and saves it in the
        history file. Refused like any one-shot start; its result changes no tool's attempt, outcome or report.
        Returns the job id."""
        with self._lock:
            if not self._one_shot_admitted('descriptions'):
                raise self._lookup_refusal()
            job = uuid4().hex
            self._send('lookup', job, {'inputs': [], 'lookup_type': 'descriptions'})
            started = time()
            self._state.active_job_id, self._state.active_lookup_type = job, 'descriptions'
            self._state.active_started_at, self._state.active_request = started, {'lines': 0}
            self._descriptions_job = dict(job_id=job, running=True, started_at=started)
            self._state.phase, self._state.error, self._state.progress_stage = 'running', None, ''
            self._state.progress_completed = self._state.progress_total = None
            self._state.elapsed_seconds = 0
            self._started_at = monotonic()
            return job

    def descriptions_state(self):
        """The Get descriptions job: ``{'job_id', 'running', 'started_at'}`` while it runs, and for the last one that
        ended also ``'ended_at'`` and ``'outcome'`` (every job's outcome shape; ``message`` says how it ended). None
        before the first."""
        with self._lock:
            return deepcopy(self._descriptions_job or self._descriptions_last)

    def _descriptions_said(self, kind, payload, job):
        """A descriptions job ended, with a result or an error. The caller holds the lock."""
        running = self._descriptions_job
        if running is None or running['job_id'] != job or self._state.phase == 'closing':
            return
        outcome = (deepcopy(payload['outcome']) if kind == 'result' else
                   dict(kind='lookup_error', message=payload['message'], matched_count=0, invalid_count=0,
                        resolution_error_count=0, miss_count=0, warning_count=0, stopped=False, details={},
                        **({'sign_in_again': True} if payload.get('sign_in_again') else {})))
        self._descriptions_last = dict(running, running=False, ended_at=time(), outcome=outcome)

    def _names_key(self, view):
        return view if view is not None else self._state.default_view or self._state.configured_view or None

    def names(self, addresses, *, view=None):
        """What the session knows of ``addresses`` (canonical text): ``{address: {'at', 'records'}}`` for those that
        were looked up, as copies; ``records`` is empty for an address Infoblox has no record of
        (``names_lookup.cells`` words an entry)."""
        with self._lock:
            cache = self._names.peek(self._names_key(view))
        return cache.view(addresses)

    def names_state(self, tool):
        """The names job of ``tool`` ('ping' or 'monitor'): ``{'job_id', 'for_job_id', 'running', 'started_at'}``
        while one runs, and for the last one that ended also ``'ended_at'``, ``'outcome'`` (every job's outcome shape;
        ``details`` holds ``ended`` and ``remaining``) and ``'failed'`` (the addresses whose lookup failed). None when
        none was started. ``for_job_id`` is the job of the result it was asked for."""
        with self._lock:
            running = self._names_job
            if running is not None and running['names_for'] == tool:
                return dict(job_id=running['job_id'], for_job_id=running['for_job_id'], running=True,
                            started_at=running['started_at'])
            return deepcopy(self._names_last.get(tool))  # (``outcome['details']['ended']``: names_lookup.ENDED)

    def _names_said(self, kind, payload, job):
        """A names job ended, with a result or an error: its entries join the copy and its end is kept for the page
        that asked. No attempt, outcome or report of a tool is touched. The caller holds the lock."""
        running = self._names_job
        if running is None or running['job_id'] != job or self._state.phase == 'closing':
            return  # (after Quit nothing is kept: the names were emptied and stay so)
        later = running.pop('later', 0)
        if kind == 'result':
            result = payload['result']
            view = result.get('view', self._names_key(running['view']))
            if running['view'] is None and result.get('defaulted'):
                self._state.default_view = view
            if result['entries'] or 'evicted' in result:
                self._names.accept(view, result['entries'], result.get('evicted', ()))
            running['view'] = view
            if (running['names_for'] == 'monitor' and result.get('switched') and
                    (self._state.attempts_by_type.get('monitor') or {}).get('job_id') == running['for_job_id']):
                self._state.monitor_names_view = view
            outcome, failed = deepcopy(payload['outcome']), list(result['failed'])
            running['scope'] = outcome['details'].get('scope', '')
            running['no_records_hint'] = outcome['details'].get('no_records_hint', False)
            # What the worker could not know: the addresses of the result this job was too small for.
            outcome['details'] = dict(outcome.get('details') or {},
                                      remaining=(outcome.get('details') or {}).get('remaining', 0) + later)
        else:
            outcome = dict(kind='lookup_error', message=payload['message'], matched_count=0, invalid_count=0,
                           resolution_error_count=0, miss_count=0, warning_count=0, stopped=False, details={},
                           **({'sign_in_again': True} if payload.get('sign_in_again') else {}))
            failed = []
        self._names_last[running['names_for']] = dict(running, running=False, ended_at=time(), outcome=outcome,
                                                      failed=failed)

    def _names_forgotten(self):
        """The settings are read again, or the session ends: what was looked up may no longer be true. The caller
        holds the lock."""
        self._names.clear()
        self._names_last.clear()
        self._state.network_views = self._state.default_view = self._state.monitor_names_view = None
        self._state.configured_view = ''
        self._state.monitor_names = None
        self._state.views_outcome = None
        self._state.names_revision += 1

    def submit(self, inputs, lookup_type='subnet', *, tcp_ports=(), interval_seconds=60, duration_seconds=None,
               typed=None):
        """Start a lookup. ``typed`` is the text the user typed into the Targets box when ``inputs`` are the lines read
        from it (``target_preview``): kept beside the request for ``last_request`` (a Retry or a new tab shows what was
        typed, not the expanded lines), never sent to the worker."""
        if lookup_type not in ('subnet', 'ip', 'ping', 'monitor', 'config_search'):
            raise ValueError('Invalid lookup type')
        with self._lock:
            if lookup_type == 'monitor':
                if self._state.phase not in USABLE or self._state.monitor_job_id or self._state.report_delete_pending:
                    raise self._monitor_refusal()
            elif not self._one_shot_admitted(lookup_type):
                raise self._lookup_refusal()
            job = uuid4().hex
            payload = {'inputs': inputs, 'lookup_type': lookup_type}
            if lookup_type in ('ping', 'monitor'):
                payload['tcp_ports'] = list(tcp_ports)
                if lookup_type == 'monitor':
                    payload.update(interval_seconds=interval_seconds, duration_seconds=duration_seconds)
            elif tcp_ports:
                raise ValueError('Ports require Ping')
            if lookup_type != 'monitor':  # a Monitor has nothing to do with a Site Demobilization preview (5.6)
                if self._state.demob_preview and self._state.demob_preview['token']:
                    self._send('demob_decline', None, {})
                self._clear_demob()
                self._state.demob_discovery = None
            self._send('lookup', job, payload)
            if lookup_type == 'ping':  # kept for this Ping and for the one whose result is on screen (R4-08)
                shown = (self._state.results_by_type.get('ping') or {}).get('job_id')
                self._ping_networks = {key: value for key, value in self._ping_networks.items() if key == shown}
                self._ping_networks[job] = names_lookup.networks_of(inputs)
                self._ping_runs.started(job, inputs, tcp_ports)
            self._last_requests[lookup_type] = {key: deepcopy(value) for key, value in payload.items()
                                                if key != 'lookup_type'}
            if isinstance(typed, str):
                self._last_requests[lookup_type]['typed'] = typed
            self._recent.add(lookup_type, typed if isinstance(typed, str) else '\n'.join(map(str, inputs)), inputs)
            summary = {'lines': sum(1 for line in inputs if line.strip())}
            summary.update({key: deepcopy(value) for key, value in payload.items()
                            if key in ('tcp_ports', 'interval_seconds', 'duration_seconds')})
            if lookup_type == 'monitor':
                self._state.results_by_type['monitor'] = None
                self._result_revisions['monitor'] += 1
                self._state.monitor_update = None
                self._state.monitor_names_view = None
                self._monitor_requests.clear()
                self._monitor_pages.clear()
                self._map_requests.clear()
                self._map_answers.clear()
                self._changes_requests.clear()
                self._changes_answers.clear()
            self._job_started(job, lookup_type, summary)
            self._attempt_revisions[lookup_type] += 1
            self._state.latest_attempt_id = job
            self._state.latest_outcome = None
            previous = self._state.latest_report_state or {}
            self._set_report_state(dict(state='pending', status='pending', filename=previous.get('filename', ''),
                                        message='Lookup in progress.', available=previous.get('available', False),
                                        saved_for_attempt=False), lookup_type, job)
            if lookup_type == 'monitor':  # the monitor slot: the one-shot slot's phase, clock and error stay
                self._state.monitor_phase = 'running'
                return job
            self._state.phase = 'running'
            self._state.error = None
            self._state.progress_stage = ''
            self._state.progress_completed = self._state.progress_total = None
            self._state.elapsed_seconds = 0
            self._started_at = monotonic()
            return job

    def _job_started(self, job, lookup_type, summary):
        """The facts of the job that now runs in its slot, and its attempt; the caller holds the lock."""
        started = time()
        if lookup_type == 'monitor':
            self._state.monitor_job_id = job
            self._state.monitor_started_at = started
            self._state.monitor_request = summary
        else:
            self._ping_partial = None
            self._state.active_job_id = job
            self._state.active_lookup_type = lookup_type
            self._state.active_started_at = started
            self._state.active_request = summary
        self._state.attempts_by_type[lookup_type] = dict(job_id=job, outcome=None, report_state=None,
                                                         started_at=started, ended_at=None, request=deepcopy(summary))

    def _signed_in(self):
        """Infoblox accepted this session's login: no attempt offers "Sign in again" any more (the refused login
        was the session's, whichever page it was typed on). What the attempt did stays said. The caller holds
        the lock."""
        for lookup_type, attempt in self._state.attempts_by_type.items():
            if attempt and (attempt.get('outcome') or {}).pop('sign_in_again', False):
                self._attempt_revisions[lookup_type] += 1
        if isinstance(self._state.latest_outcome, dict):
            self._state.latest_outcome.pop('sign_in_again', None)

    def _job_ended(self):
        """Nothing runs any more: the job's facts leave the snapshot and its attempt gets the time it ended. The
        caller holds the lock."""
        lookup_type = self._state.active_lookup_type
        attempt = self._state.attempts_by_type.get(lookup_type) if lookup_type is not None else None
        if (attempt is not None and attempt.get('job_id') == self._state.active_job_id
                and attempt.get('ended_at') is None):
            attempt['ended_at'] = time()
        self._ping_partial = None
        if self._names_job is not None:  # a names job that ended, however it ended
            self._names_job = None
            self._state.names_revision += 1
        self._descriptions_job = None  # (its end is kept by _descriptions_said)
        self._state.active_job_id = None
        self._state.active_lookup_type = None
        self._state.active_started_at = None
        self._state.active_request = None
        self._state.save_waiting = False

    def _monitor_ended(self):
        """The monitor slot is idle again: its job's facts leave the snapshot and its attempt gets the time it ended.
        The one-shot slot and ``phase`` are not touched. The caller holds the lock."""
        attempt = self._state.attempts_by_type.get('monitor')
        if (attempt is not None and attempt.get('job_id') == self._state.monitor_job_id
                and self._state.monitor_job_id is not None and attempt.get('ended_at') is None):
            attempt['ended_at'] = time()
        self._state.monitor_job_id = None
        self._state.monitor_phase = 'idle'
        self._state.monitor_started_at = None
        self._state.monitor_request = None
        self._state.monitor_save_waiting = self._state.monitor_saving = False

    def _slot_of(self, job):
        """The slot that runs job ``job`` now: 'monitor', 'oneshot', or None (no job, or one that has ended)."""
        if job is None:
            return None
        if job == self._state.monitor_job_id:
            return 'monitor'
        if job == self._state.active_job_id:
            return 'oneshot'
        return None

    def ping_partial(self, job_id=None, after=0):
        """The running Ping's rows so far, or None while it has none: ``{job_id, count, completed, total, revision,
        rows}``. ``rows`` are those after the first ``after`` of the job ``job_id``; a page that held another job's rows
        (or none) gets them all. They are copies. The final result replaces them (this answers None from then on), and
        a job that ends any other way leaves none, so a stopped or failed Ping presents no partial row as a result."""
        if type(after) is not int or after < 0:  # not a bool (True is not 1 here), not a float, not negative
            raise ValueError('after is a count of rows: a whole number, 0 or more')
        with self._lock:
            held = self._ping_partial
            if held is None:
                return None
            start = after if job_id == held['job_id'] else 0
            return dict(job_id=held['job_id'], count=len(held['rows']), completed=held['completed'],
                        total=held['total'], revision=held['revision'], rows=deepcopy(held['rows'][start:]))

    def ping_previous(self, job_id):
        """The run that the Ping result of ``job_id`` is compared with (R4-06): ``{'at', 'icmp', 'answered',
        'silent'}``, the wall clock at which the last complete run of the same targets and ports ended, whether ICMP
        ran in it, and the frozen sets of its hosts (folded names) that answered and that were silent; None for the
        first run of a request, a run that was stopped, failed or left hosts unprobed, and any job but the one whose
        result is on screen (a page keeps what it read: ``ping.ping_comparison``). Never in a snapshot; ``ping_compare.ping_diff`` reads it."""
        with self._lock:
            held = self._ping_runs.previous(job_id)
            return dict(held) if held else None

    def last_request(self, lookup_type):
        """What the tool was last asked in this session, for a tab that has no draft of its own (a new tab), or None.

        ``{'inputs': lines}`` as they were submitted, and ``'typed'`` (the text of the Targets box they were read from)
        when the page gave it; Ping and Monitor add ``'tcp_ports'``, Monitor
        ``'interval_seconds'`` and ``'duration_seconds'``; Configuration Search's inputs are its terms; Site
        Demobilization gives ``{'site': text}``. It is the last request the controller accepted and sent, whatever
        became of it, and it outlives its job. Kept in memory only: never in a snapshot, a URL or a file, and gone
        when the session closes."""
        with self._lock:
            return deepcopy(self._last_requests.get(lookup_type))

    def recent_requests(self, lookup_type):
        """The last ten accepted requests of a tool with a Targets box (Subnets, IP, Ping, Monitor), newest first, as
        ``{text, at, count, head}``: the text of the box as typed (``submit``'s ``typed``, else the lines joined), when
        it was accepted, how many lines it sent and its first items. One entry per text. Shared by the tabs of the
        session, kept by Clear results (as ``last_request`` is) and gone at Quit; never in a snapshot or a file."""
        return self._recent.entries(lookup_type)

    def clear_results(self, lookup_type, *, attempt_job_id, result_job_id):
        """Forget what the tool's page shows: its last result and its last attempt (the outcome, the diagnostics and the
        attempt's report note), and for a Monitor the stopped run's rounds, so that a page opened or reloaded after
        this one finds nothing to show, as on a first visit. Raises ``RuntimeError`` while a job of the tool runs,
        saves or waits (nothing is stopped or cancelled here) and ``ValueError`` for a tool that is not one of ours.

        Not touched: the report workbook (what was saved stays saved), the Monitor's history files, the request the
        tool was last asked (``last_request``: it is the form's, and a new tab's prefill) and a Site Demobilization
        preview that waits for consent. The page's revisions move, so every tab that polls the tool sees it empty.
        Ping's earlier runs (``ping_previous``, the run comparison) are forgotten with its result.

        ``attempt_job_id`` and ``result_job_id`` are the ids of the attempt and of the result the page drew (None for
        none): what the tool holds now must be those, or ``ResultsChanged`` is raised and nothing is forgotten (another
        tab ran the tool since: the page would clear results it never showed)."""
        with self._lock:
            if lookup_type not in self._result_revisions:
                raise ValueError(f'Unknown tool: {lookup_type!r}')
            state = self._state
            running = (state.monitor_job_id is not None if lookup_type == 'monitor'
                       else state.active_job_id is not None and state.active_lookup_type == lookup_type)
            if running:
                raise RuntimeError('This tool is running. Clear its results when it has finished.')
            held = (state.results_by_type.get(lookup_type), state.attempts_by_type.get(lookup_type))
            if ((held[1] or {}).get('job_id'), (held[0] or {}).get('job_id')) != (attempt_job_id, result_job_id):
                raise ResultsChanged()
            jobs = {entry.get('job_id') for entry in held if entry and entry.get('job_id')}
            state.results_by_type[lookup_type] = None
            state.attempts_by_type[lookup_type] = None
            self._result_revisions[lookup_type] += 1
            self._attempt_revisions[lookup_type] += 1
            if state.latest_attempt_id in jobs:
                state.latest_attempt_id = state.latest_outcome = None
            if lookup_type == 'subnet':
                state.result = state.result_job_id = None
            elif lookup_type == 'ping':
                self._ping_runs.forget()  # as on a first visit: the next run has nothing before it
            elif lookup_type in ('config_search', 'demob'):
                for queries in (self._config_requests, self._config_pages):
                    for query, entry in list(queries.items()):
                        if entry['job_id'] in jobs:
                            queries.pop(query, None)
                if lookup_type == 'demob':
                    state.demob_discovery = None
            elif lookup_type == 'monitor':
                state.monitor_update = None
                for queries in (self._monitor_requests, self._monitor_pages, self._map_requests, self._map_answers,
                                self._changes_requests, self._changes_answers):
                    queries.clear()

    def _clear_demob(self):
        self._state.demob_preview = None
        self._demob_expires = 0
        self._demob_requests.clear()
        self._demob_pages.clear()

    def _one_shot_admitted(self, lookup_type):
        """Whether a one-shot job of ``lookup_type`` may start now (plan 5.2): the session is ``ready`` with the
        one-shot slot idle and no report deletion, and, for a tool that may not run beside a Monitor, no Monitor.
        The caller holds the lock."""
        return (self._state.phase == 'ready' and not self._state.active_job_id and not self._state.report_delete_pending
                and self._doctor_request is None  # Check setup holds the one-shot slot too (R4-09)
                and (lookup_type in ONE_SHOT_BESIDE_MONITOR or not self._state.monitor_job_id))

    def _lookup_refusal(self):
        """Why a lookup cannot start now; the caller holds the lock."""
        if self._state.phase == 'ready' and not self._state.active_job_id and self._state.report_delete_pending:
            return ReportDeletionInProgress()
        if self._state.phase == 'ready' and not self._state.active_job_id and self._doctor_request is not None:
            return RuntimeError(doctor.RUNNING)
        return RuntimeError('A lookup is already active or session is unavailable')

    def _monitor_refusal(self):
        """Why a Monitor cannot start now; the caller holds the lock."""
        if self._state.phase in USABLE and not self._state.monitor_job_id and self._state.report_delete_pending:
            return ReportDeletionInProgress()
        if self._state.phase in USABLE and self._state.monitor_job_id:
            return RuntimeError(MONITOR_BUSY)
        return RuntimeError('A lookup is already active or session is unavailable')

    def request_doctor(self):
        """Run the checks of ``cn doctor`` in the worker (Settings' Check setup, the setup card): the id of the run,
        whose answer becomes ``SessionSnapshot.doctor_report``. A run already on its way is shared (its id is given
        again). Admitted while the one-shot slot is idle in a ready session, a Monitor or not (plan, "R4-09 design
        note"); else ``RuntimeError`` with the page's reason."""
        with self._lock:
            if self._doctor_request is not None:
                return self._doctor_request
            if self._state.phase != 'ready' or self._state.active_job_id:
                raise RuntimeError(doctor.unavailable(self._state) or 'Check setup is unavailable.')
            request_id = uuid4().hex
            self._send('doctor', None, {'request_id': request_id})
            self._doctor_request, self._doctor_generation = request_id, self._state.config_generation
            self._state.doctor_pending = True
            self._state.doctor_started_at = time()
            return request_id

    def _doctor_ended(self):
        """No answer will come: the session is ending, has failed or lost its runtime. Nothing is pending any more, so
        nothing waits for it (a later start finds the slot free). The caller holds the lock."""
        self._doctor_request = None
        self._state.doctor_pending = False
        self._state.doctor_started_at = None

    def _start_demob(self, kind, payload):
        if not self._one_shot_admitted('demob'):
            raise self._lookup_refusal()
        job = uuid4().hex
        self._send(kind, job, payload)
        if kind == 'demob_lookup':
            self._last_requests['demob'] = {'site': payload['site']}
        self._job_started(job, 'demob', {'lines': 1})
        self._attempt_revisions['demob'] += 1
        self._state.latest_attempt_id = job
        self._state.latest_outcome = None
        previous = self._state.latest_report_state or {}
        self._set_report_state(dict(state='pending', status='pending', filename=previous.get('filename', ''),
                                    message='Site check in progress.', available=previous.get('available', False),
                                    saved_for_attempt=False), 'demob', job)
        self._state.phase = 'running'
        self._state.error = None
        self._state.progress_stage = ''
        self._started_at = monotonic()
        return job

    def submit_demob_lookup(self, site):
        with self._lock:
            if not self._one_shot_admitted('demob'):
                raise self._lookup_refusal()
            # Invalidate the old preview even if the new input is invalid.
            if self._state.demob_preview and self._state.demob_preview['token']:
                self._send('demob_decline', None, {})
            self._clear_demob()
            self._state.demob_discovery = None
            return self._start_demob('demob_lookup', {'site': site})

    def confirm_demob_search(self, token):
        with self._lock:
            if self._state.report_delete_pending:
                raise ReportDeletionInProgress()
            preview = self._state.demob_preview
            if not preview or monotonic() >= self._demob_expires or preview['token'] != token:
                if preview and monotonic() >= self._demob_expires:
                    self._clear_demob()
                raise ValueError('Preview is unavailable or expired')
            job = self._start_demob('demob_confirm', {'token': token})
            self._state.demob_discovery = deepcopy({key: preview[key] for key in ('site', 'status', 'message', 'notices')})
            self._clear_demob()
            return job

    def discard_demob_for_replacement(self):
        """Invalidate the current preview for a replacement attempt, including blank input."""
        with self._lock:
            if not self._one_shot_admitted('demob'):
                raise self._lookup_refusal()
            preview = self._state.demob_preview
            self._clear_demob()
            if preview and preview['token']:
                self._send('demob_decline', None, {})

    def decline_demob(self, token):
        with self._lock:
            preview = self._state.demob_preview
            if not preview or preview['token'] != token:
                return
            self._clear_demob()
            if self._state.phase not in {'closing', 'closed', 'failed'}:
                self._send('demob_decline', None, {})

    def request_demob_page(self, token, offset, limit=50, *, sort_by=None, descending=False, filter_by=None, filter_text=''):
        with self._lock:
            preview = self._state.demob_preview
            if not preview or monotonic() >= self._demob_expires or preview['token'] != token:
                if preview and monotonic() >= self._demob_expires:
                    self._clear_demob()
                raise ValueError('Preview is unavailable or expired')
            if len(self._demob_requests) + len(self._demob_pages) >= 8:
                raise RuntimeError('Too many outstanding preview pages')
            query_id = uuid4().hex
            payload = dict(token=token, offset=offset, limit=limit, query_id=query_id)
            if sort_by is not None or filter_by is not None or filter_text or descending:
                payload.update(sort_by=sort_by, descending=descending, filter_by=filter_by, filter_text=filter_text)
            self._send('demob_page', None, payload)
            self._demob_requests[query_id] = payload
            return query_id

    def demob_page(self, query_id):
        with self._lock:
            if monotonic() >= self._demob_expires:
                self._clear_demob()
            return deepcopy(self._demob_pages.get(query_id))

    def release_demob_page(self, query_id):
        with self._lock:
            self._demob_requests.pop(query_id, None)
            self._demob_pages.pop(query_id, None)

    def cancel(self, job_id):
        """Stop job ``job_id``: only the slot that runs it stops (plan 5.2). A one-shot job stops while it runs and
        while it waits for the report gate (``saving`` with ``save_waiting``; once it is inside the gate the worker
        ignores the stop and the attempt is saved, so none is sent); a Monitor while it runs (a stopped Monitor saves what it has anyway)."""
        with self._lock:
            slot = self._slot_of(job_id)
            if slot == 'oneshot' and (self._state.phase == 'running'
                                      or (self._state.phase == 'saving' and self._state.save_waiting)):
                self._send('cancel', job_id, {})
                self._state.phase = 'stopping'
            elif slot == 'monitor' and self._state.monitor_phase == 'running' and self._state.phase in USABLE:
                self._send('cancel', job_id, {})
                self._state.monitor_phase = 'stopping'

    def reply_credentials(self, request_id, reply, *, remember=False):
        """Answer the worker's credential request. True when the answer is a password that the lookup checks at
        Infoblox before it goes on (the request names ``tries_left``): `sign_in_checking` is then true until the
        worker's verdict, and the dialog may stay open for it."""
        with self._lock:
            request = self._state.credential_request
            if not request or request['request_id'] != request_id:
                return False
            self._send('credentials_reply', self._state.active_job_id, {
                'request_id': request_id,
                'reply': None if reply is None else {'username': reply.username, 'password': reply.password},
                'remember': remember,
            })
            self._state.credential_request = None
            self._sign_in_job = self._state.active_job_id if reply is not None and request.get('tries_left') else None
            return self._checking()

    def sign_in_checking(self):
        """SessionSnapshot.sign_in_checking, without a snapshot."""
        with self._lock:
            return self._checking()

    def cancel_sign_in(self):
        """Stop the lookup whose sign-in Infoblox is checking (Cancel in the dialog that waits for the answer)."""
        with self._lock:
            if self._checking():
                self.cancel(self._state.active_job_id)
            elif self._sign_in_job is not None and self._sign_in_job == self._state.active_job_id:
                # The refusal's request came in before this Cancel was handled: answer it with nothing, as the
                # dialog's own Cancel does, so the lookup ends instead of asking for a password again.
                request = self._state.credential_request
                if request and self._state.phase == 'running':
                    self.reply_credentials(request['request_id'], None)

    def _checking(self):
        return (self._sign_in_job is not None and self._sign_in_job == self._state.active_job_id
                and self._state.phase == 'running' and self._state.credential_request is None)

    def forget_credentials(self):
        with self._lock:
            if self._state.phase not in {'closing', 'closed', 'failed'}:
                self._send('forget_credentials', None, {})

    def snapshot(self):
        with self._lock:
            if (self._state.demob_preview and self._state.demob_preview['token'] is not None
                    and monotonic() >= self._demob_expires):
                self._clear_demob()
            state = deepcopy(self._state)
            state.sign_in_checking = self._checking()
            if self._started_at is not None:
                state.elapsed_seconds = monotonic() - self._started_at
            return state

    def page_snapshot(self, lookup_type, *, result_revision=None, attempt_revision=None):
        """Return atomic metadata and detached changed payloads for one page."""
        with self._lock:
            if (self._state.demob_preview and self._state.demob_preview['token'] is not None
                    and monotonic() >= self._demob_expires):
                self._clear_demob()
            result_version = self._result_revisions[lookup_type]
            attempt_version = self._attempt_revisions[lookup_type]
            result_changed = result_revision != result_version
            attempt_changed = attempt_revision != attempt_version
            result = self._state.results_by_type.get(lookup_type) or {}
            attempt = self._state.attempts_by_type.get(lookup_type) or {}
            # These fields contain the large per-tool data; never copy them as
            # part of routine metadata or expose references into controller state.
            state = deepcopy(replace(self._state, results_by_type={}, attempts_by_type={},
                                     result=None, latest_outcome=None, sign_in_checking=self._checking()))
            if self._started_at is not None:
                state.elapsed_seconds = monotonic() - self._started_at
            diagnostic = attempt.get('result') or {}
            attempt_result = None
            if attempt_changed and lookup_type == 'ping':
                attempt_result = deepcopy({key: diagnostic.get(key, []) for key in
                                           ('input_errors', 'resolution_errors')})
            elif attempt_changed and lookup_type in ('config_search', 'demob') and attempt.get('result') is not None:
                attempt_result = deepcopy({key: diagnostic[key] for key in
                                           ('status', 'total', 'errors', 'missing_nets')})
            elif attempt_changed and lookup_type == 'monitor' and 'result' in attempt:
                # Monitor's validated result is compact and includes failures from finalization.
                attempt_result = deepcopy(attempt['result'])
            meta = {key: deepcopy(attempt.get(key)) for key in ('started_at', 'ended_at', 'request')} if attempt else None
            return PageSnapshot(state, result_version, attempt_version, result_changed, attempt_changed,
                result.get('job_id'), deepcopy(result.get('result')) if result_changed else None,
                attempt.get('job_id'), deepcopy(attempt.get('outcome')) if attempt_changed else None,
                attempt_result, deepcopy(attempt.get('report_state')), meta)

    def current_credential_request(self):
        """Revalidate a prompt without traversing retained results."""
        with self._lock:
            if self._state.phase in {'closing', 'closed', 'failed'}:
                return None
            return deepcopy(self._state.credential_request)

    def current_phase(self):
        """Read the lifecycle phase without copying retained results."""
        with self._lock:
            return self._state.phase

    def request_monitor_delete(self, action, run_id=None, request_id=None, generation=None, *, ids=None):
        with self._lock:
            if generation is not None and generation != self._state.config_generation:
                raise RuntimeError(STALE_CONFIRMATION)
            if self._state.phase not in {'ready', 'running', 'stopping', 'saving'}:
                raise RuntimeError('Session unavailable')
            if self._delete_pending is not None:
                raise RuntimeError('A history deletion is already in progress')
            if len(self._delete_results) >= 32:
                raise RuntimeError('Too many unclaimed history deletion results')
            query_id = uuid4().hex
            payload = dict(action=action, run_id=run_id, request_id=request_id, query_id=query_id)
            if ids is not None:
                payload['ids'] = list(ids)
            validate(envelope(self.session_id, None, 'monitor_delete', payload))
            self._send('monitor_delete', None, payload)
            self._delete_pending = query_id
            self._delete_abandoned = False
            return query_id

    def monitor_delete_result(self, query_id):
        with self._lock:
            return deepcopy(self._delete_results.get(query_id))

    def release_monitor_delete_result(self, query_id):
        with self._lock:
            if self._delete_pending == query_id:
                self._delete_abandoned = True
            self._delete_results.pop(query_id, None)

    async def saved_monitor_view(self, lines, tcp_ports):
        """Read the latest names view of these targets and ports without starting a Monitor."""
        from asyncio import sleep, to_thread
        from cn_tool.modules.ping_monitor import PingMonitorModule

        invalid = []
        inputs = [line.strip() for line in lines if line.strip()]
        request = await to_thread(PingMonitorModule()._request, inputs, tuple(tcp_ports),
                                  lambda target, reason: invalid.append(target))
        if request is None or invalid:
            return None
        try:
            query_id = self.request_monitor_history('saved_view', request.key, limit=1)
        except RuntimeError:
            return None
        deadline = monotonic() + 5
        try:
            while monotonic() < deadline:
                page = self.monitor_history_page(query_id)
                if page is not None:
                    return page['items'][0]['view'] if page['items'] else None
                await sleep(.05)
        finally:
            self.release_monitor_history_page(query_id)
        return None

    def request_monitor_history(self, kind, parent=None, cursor=None, limit=100, sort=None, descending=False, group='all', filter_field='host', filter_text='',
                                since=None, until=None, names=None, names_view=_DEFAULT_NAMES_VIEW):
        """Ask the worker for one History page. ``since`` and ``until`` (days, inclusive, or None) are the date range
        of the series kinds (``protocol.SERIES_KINDS``: a saved target's runs by day), which always name both.
        ``names`` ('recorded' or 'current', with ``sort``) adds the Infoblox names to a saved round's hosts (D-202)."""
        with self._lock:
            if self._state.phase not in {'ready', 'running', 'stopping', 'saving'}:
                raise RuntimeError('Session unavailable')
            query_id = uuid4().hex
            payload = dict(kind=kind, parent=parent, cursor=cursor, limit=limit, query_id=query_id)
            if sort is not None:
                payload.update(sort=sort, descending=descending, group=group, filter_field=filter_field, filter_text=filter_text)
                if names is not None:
                    payload['names'] = names
                if names_view is not _DEFAULT_NAMES_VIEW:
                    payload['names_view'] = names_view
            if kind in SERIES_KINDS:
                payload.update(since=since, until=until)
            self._send('monitor_history', None, payload)
            self._history_requests[query_id] = (kind, limit)
            return query_id

    def monitor_history_page(self, query_id):
        with self._lock:
            return deepcopy(self._history_pages.get(query_id))

    def release_monitor_history_page(self, query_id):
        with self._lock:
            self._history_requests.pop(query_id, None)
            self._history_pages.pop(query_id, None)

    def release_monitor_live_page(self, query_id):
        with self._lock:
            self._monitor_requests.pop(query_id, None)
            self._monitor_pages.pop(query_id, None)

    def request_monitor_live_page(self, job_id, run_id, revision, offset, limit=100, sort=None, descending=False, group='all', filter_field='host', filter_text='', filter_exact=False, names=False):
        """``filter_exact`` lists the hosts whose filtered field is ``filter_text`` (case-folded), not those that
        contain it; it needs the filter it qualifies, so a request without ``sort`` is refused with it. ``names``
        (R4-08d) asks for the rows' Infoblox name and description from what the worker has looked up (no request)."""
        with self._lock:
            update = self._state.monitor_update
            selected = self._state.attempts_by_type['monitor'] or {}
            if (self._state.phase in {'closing', 'closed', 'failed'} or not update or
                    selected.get('job_id') != job_id or update['run_id'] != run_id or update['revision'] != revision):
                raise RuntimeError('Monitor snapshot is unavailable or expired')
            query_id = uuid4().hex
            payload = dict(job_id=job_id, run_id=run_id, revision=revision, offset=offset, limit=limit, query_id=query_id)
            if sort is not None:
                payload.update(sort=sort, descending=descending, group=group, filter_field=filter_field, filter_text=filter_text)
            if filter_exact:
                payload['filter_exact'] = True
            if names:
                payload['names'] = True
            self._send('monitor_live_page', None, payload)
            self._monitor_requests[query_id] = payload
            return query_id

    def monitor_live_page(self, query_id):
        with self._lock:
            return deepcopy(self._monitor_pages.get(query_id))

    def _request_map(self, kind, job_id, run_id, revision, **position):
        with self._lock:
            update = self._state.monitor_update
            selected = self._state.attempts_by_type['monitor'] or {}
            if (self._state.phase in {'closing', 'closed', 'failed'} or not update or
                    selected.get('job_id') != job_id or update['run_id'] != run_id or update['revision'] != revision):
                raise RuntimeError('Monitor snapshot is unavailable or expired')
            if len(self._map_requests) + len(self._map_answers) >= 16:
                raise RuntimeError('Too many outstanding map queries')
            query_id = uuid4().hex
            payload = dict(job_id=job_id, run_id=run_id, revision=revision, query_id=query_id, **position)
            self._send(kind, None, payload)
            self._map_requests[query_id] = (kind, payload)
            return query_id

    def _map_answer(self, query_id):
        with self._lock:
            return deepcopy(self._map_answers.get(query_id))

    def _release_map(self, query_id):
        with self._lock:
            self._map_requests.pop(query_id, None)
            self._map_answers.pop(query_id, None)

    def request_monitor_live_map(self, job_id, run_id, revision, show=-1):
        """Ask for the Map view of the current round; ``show`` is the one block drawn when the map is over its cap."""
        return self._request_map('monitor_live_map', job_id, run_id, revision, show=show)

    def request_monitor_live_host(self, job_id, run_id, revision, block, cell):
        """Ask what the current round knows of the host at ``cell`` of ``block`` of the Map view."""
        return self._request_map('monitor_live_host', job_id, run_id, revision, block=block, cell=cell)

    monitor_live_map = monitor_live_host = _map_answer
    release_monitor_live_map = release_monitor_live_host = _release_map

    def request_monitor_live_changes(self, job_id, run_id, after=0, limit=CHANGES_PAGE_MAX):
        """Ask for the run's change feed after sequence number ``after`` (0: from the start): at most ``limit``
        entries, oldest first. Ask again from the last entry's ``seq`` while it is below the answer's ``last_seq``.
        The feed is the run's, not a round's: it is asked whenever ``monitor_update``'s ``changes_seq`` moved, and
        it stays after the run ends, until the next Monitor."""
        if (type(after) is not int or not 0 <= after <= SEQ_MAX or
                type(limit) is not int or not 1 <= limit <= CHANGES_PAGE_MAX):  # never a bool or a float
            raise RuntimeError('Monitor change feed position or limit is invalid')
        with self._lock:
            update = self._state.monitor_update
            selected = self._state.attempts_by_type['monitor'] or {}
            if (self._state.phase in {'closing', 'closed', 'failed'} or not update or
                    selected.get('job_id') != job_id or update['run_id'] != run_id):
                raise RuntimeError('Monitor change feed is unavailable')
            if len(self._changes_requests) + len(self._changes_answers) >= 8:
                raise RuntimeError('Too many outstanding change feed queries')
            query_id = uuid4().hex
            payload = dict(job_id=job_id, run_id=run_id, after=after, limit=limit, query_id=query_id)
            self._send('monitor_live_changes', None, payload)
            self._changes_requests[query_id] = payload
            return query_id

    def monitor_live_changes(self, query_id):
        with self._lock:
            return deepcopy(self._changes_answers.get(query_id))

    def release_monitor_live_changes(self, query_id):
        with self._lock:
            self._changes_requests.pop(query_id, None)
            self._changes_answers.pop(query_id, None)

    def request_config_search_page(self, job_id, offset, limit=50, *, sort_by=None, descending=False, filter_by=None, filter_text=''):
        with self._lock:
            result = (self._state.results_by_type['config_search'] or {})
            demob = self._state.results_by_type['demob'] or {}
            if demob.get('job_id') == job_id:
                result = demob
            if (self._state.phase in {'closing', 'closed', 'failed'} or result.get('job_id') != job_id):
                raise RuntimeError('Configuration result is unavailable or expired')
            if len(self._config_requests) + len(self._config_pages) >= 8:
                raise RuntimeError('Too many outstanding configuration pages')
            query_id = uuid4().hex
            payload = dict(job_id=job_id, offset=offset, limit=limit, query_id=query_id)
            if sort_by is not None or filter_by is not None or filter_text or descending:
                payload.update(sort_by=sort_by, descending=descending, filter_by=filter_by, filter_text=filter_text)
            self._send('config_search_page', None, payload)
            self._config_requests[query_id] = payload
            return query_id

    def config_search_page(self, query_id):
        with self._lock:
            return deepcopy(self._config_pages.get(query_id))

    def release_config_search_page(self, query_id):
        with self._lock:
            self._config_requests.pop(query_id, None)
            self._config_pages.pop(query_id, None)

    def request_report_delete(self, generation=None) -> str:
        """Reserve the shared workbook before sending a path-free deletion request. ``generation`` is the
        ``config_generation`` the confirmation was opened under: one from before a reload is refused."""
        with self._lock:
            if generation is not None and generation != self._state.config_generation:
                raise RuntimeError(STALE_CONFIRMATION)
            if self._state.report_delete_pending:
                raise ReportDeletionInProgress()
            if not self._state.quiet:
                raise RuntimeError(texts.sentence(texts.busy_reason(self._state),
                                                  'The report is busy or the session is unavailable. '
                                                  'Try again when it is ready'))
            if not (self._state.report_state or {}).get('available'):
                raise RuntimeError('No accumulated report exists.')
            request_id = uuid4().hex
            self._report_delete_request = request_id
            self._report_delete_abandoned = False
            self._state.report_delete_pending = True
            try:
                self._send('delete_report', None, {'request_id': request_id})
            except BaseException:
                self._report_delete_request = None
                self._state.report_delete_pending = False
                raise
            return request_id

    def report_delete_result(self, request_id: str) -> dict | None:
        """Return a detached completion for the tab that requested deletion."""
        with self._lock:
            return deepcopy(self._report_delete_results.get(request_id))

    def release_report_delete_result(self, request_id: str) -> None:
        """Abandon local presentation without cancelling the shared operation."""
        with self._lock:
            self._report_delete_results.pop(request_id, None)
            if request_id == self._report_delete_request:
                self._report_delete_abandoned = True

    def _clear_report_requests(self):
        self._report_requests.clear()
        self._workbook_snapshots.clear()
        self._state.report_snapshot_pending = False
        self._report_delete_request = None
        self._state.report_delete_pending = False
        self._report_delete_abandoned = False
        self._report_delete_results.clear()

    def request_report_snapshot(self):
        with self._lock:
            if self._state.report_delete_pending:
                raise ReportDeletionInProgress()
            if self._state.phase not in {'ready', 'running', 'stopping', 'saving'}:
                raise RuntimeError('Session unavailable')
            request_id = uuid4().hex
            self._report_requests.add(request_id)
            self._workbook_snapshots.add(request_id)
            self._state.report_snapshot_pending = True
            try:
                self._send('snapshot_report', None, {'request_id': request_id})
            except BaseException:
                self._report_requests.discard(request_id)
                self._workbook_snapshots.discard(request_id)
                self._state.report_snapshot_pending = bool(self._workbook_snapshots)
                raise
            return request_id

    def request_coverage_export(self, parent):
        """Ask the worker for the CSV of every ``Unseen`` host of request ``parent`` (a history ``requests`` row id).
        The reply is a ``report_snapshot``, so it completes, downloads and is released as the workbook is."""
        with self._lock:
            if self._state.phase not in {'ready', 'running', 'stopping', 'saving'}:
                raise RuntimeError('Session unavailable')
            request_id = uuid4().hex
            payload = dict(request_id=request_id, parent=parent)
            validate(envelope(self.session_id, None, 'monitor_coverage_export', payload))
            self._send('monitor_coverage_export', None, payload)
            self._report_requests.add(request_id)
            return request_id

    def report_completion(self, request_id):
        """Path-free completion retained independently for every requesting tab."""
        with self._lock:
            return deepcopy(self._report_completions.get(request_id))

    def acknowledge_report_completion(self, request_id):
        """Consume presentation metadata without deleting a streaming snapshot."""
        with self._lock:
            self._report_completions.pop(request_id, None)

    def resolve_snapshot(self, request_id):
        """Private server download accessor; paths never enter browser snapshots."""
        with self._lock:
            path = self._report_paths[request_id]
            self._report_streams.add(request_id)
            return path

    def release_report_request(self, request_id):
        """A page that no longer wants a snapshot (a reset, or the page closing) gives it up. Its late completion is
        dropped and its file removed on arrival. A file the browser is streaming is left to that stream's
        ``release_snapshot``. The worker is still preparing a released workbook download, so
        ``report_snapshot_pending`` stays true: its late reply clears it, not this call."""
        with self._lock:
            self._report_requests.discard(request_id)
            if request_id not in self._report_streams:
                self._remove_snapshot(request_id)

    def _remove_snapshot(self, request_id):
        path = self._report_paths.pop(request_id, None)
        self._report_completions.pop(request_id, None)
        if path is not None:
            _remove_file(path)

    def release_snapshot(self, request_id):
        """Server calls after streaming finishes; the configured workbook is untouched."""
        from pathlib import Path
        with self._lock:
            self._report_streams.discard(request_id)
            path = self._report_paths.get(request_id)
            if path is not None:
                try:
                    Path(path).unlink(missing_ok=True)
                except OSError:
                    self._state.report_snapshot = dict(request_id=request_id, status='failed',
                                                       error='Could not remove temporary report download.')
                    return False
                self._report_paths.pop(request_id, None)
            self._report_completions.pop(request_id, None)
            return True

    def quit(self, *, interrupted=False):
        with self._lock:
            if self._state.phase == 'closed':
                return
            if interrupted and self._interrupt is not None:
                self._interrupt.set()
            if self._state.phase == 'closing':
                return
            self._state.phase = 'closing'
            self._last_requests.clear()
            self._recent.clear()
            self._names_forgotten()
            self._clear_demob()
            self._state.demob_discovery = None
            self._clear_report_availability()
            self._doctor_ended()
            self._state.credential_request = None
            if self._disconnected:
                self._state.error = None
                # The reader owns joining the dead child; never replay exit hooks.
                if self._reader_finished or self._process is None:
                    self._state.phase = 'closed'
                return
            self._send('shutdown', None, {'interrupted': interrupted})

    def _set_report_state(self, report, lookup_type=None, job=None):
        """The workbook's state is the latest report the session heard of; ``lookup_type`` and ``job`` name the
        attempt it is also about (a slot's own job), which keeps it: two slots' reports are two attempts' states."""
        if self._state.phase in {'setup_required', 'closing', 'failed', 'closed'}:
            report = dict(report, available=False)
        self._state.latest_report_state = report
        # The current workbook and the latest attempt have independent lifetimes.
        # A no-write attempt must not revive an older tool's saved-workbook label.
        current = self._state.report_state or {}
        if current.get('state') != 'deleted' or report.get('available'):
            self._state.report_state = report
        # Without ``lookup_type`` it is about the workbook only (ready, a deletion): no attempt takes it as its own.
        attempt = self._state.attempts_by_type.get(lookup_type) if lookup_type is not None and job is not None else None
        if attempt is not None and attempt['job_id'] == job:
            attempt['report_state'] = deepcopy(report)

    def _running_attempts(self):
        """The attempts of the jobs both slots run now."""
        for kind, owner in ((self._state.active_lookup_type, self._state.active_job_id),
                            ('monitor', self._state.monitor_job_id)):
            attempt = self._state.attempts_by_type.get(kind) if kind is not None and owner is not None else None
            if attempt is not None and attempt['job_id'] == owner:
                yield attempt

    def _clear_report_availability(self):
        """The workbook is no longer available: the session's state says so, and each running attempt keeps its own
        state with ``available`` off (never another slot's save)."""
        report = self._state.latest_report_state or self._state.report_state
        if report is not None:
            self._set_report_state(dict(report, available=False))
        for attempt in self._running_attempts():
            if attempt.get('report_state') is not None:
                attempt['report_state'] = dict(attempt['report_state'], available=False)

    def _accept(self, event):
        with self._lock:
            if event['session_id'] != self.session_id:
                return
            kind, payload, job = event['kind'], event['payload'], event['job_id']
            # The slot is found from the event's job (plan 5.6): an event of a job that neither slot runs is dropped.
            slot = self._slot_of(job)
            if job is not None and slot is None:
                return
            slot_type = 'monitor' if slot == 'monitor' else self._state.active_lookup_type
            if kind in {'progress', 'report_state', 'result', 'lookup_context', 'monitor_update'} or (kind == 'error' and job is not None):
                if not job or payload.get('lookup_type') != slot_type:
                    return
            if slot == 'monitor' and kind not in {'monitor_update', 'report_state', 'result', 'error'}:
                return  # progress, prompts, partial rows and the sign-in's context are the one-shot job's
            if slot == 'oneshot' and kind == 'monitor_update':
                return
            if self._state.phase in {'failed', 'closed'}:
                return
            if kind == 'reload_result':
                if self._reload_mode == 'reload':
                    self._reload_ended(payload['status'], payload['message'])
                return
            if kind == 'ready' and self._reload_mode == 'retry':
                self._reload_ended('applied')
            if kind == 'setup_required' or (kind == 'error' and job is None):
                self._reload_ended('failed', payload['message'])
            if kind == 'ready':
                self._state.scope, self._state.username = payload['scope'], payload['username']
                self._state.report_warning = payload.get('report_warning', '')
                self._state.infoblox_configured = payload.get('infoblox_configured')
                self._state.config_found = payload.get('config_found')
                self._state.omnibox = payload.get('omnibox') is True
                self._state.configured_view = payload.get('network_view', '')
                self._state.monitor_names = payload.get('monitor_names')
                self._state.site_code_pattern = payload.get('site_code_pattern', '')
                if self._state.phase != 'closing':
                    self._state.phase = 'ready'
                if 'report_state' in payload:
                    self._set_report_state(payload['report_state'])
            elif kind == 'setup_required':
                if self._state.phase != 'closing':
                    self._state.phase = 'setup_required'
                self._clear_report_availability()
                self._doctor_ended()
                self._state.infoblox_configured = self._state.config_found = None
                self._state.omnibox, self._state.site_code_pattern = False, ''
                self._names_forgotten()
                self._state.error = payload['message']
                self._state.credential_request = None
            elif kind == 'credentials_required':
                if job and job == self._state.active_job_id and self._state.phase != 'closing':
                    self._state.credential_request = payload  # `_sign_in_job` stays: Cancel may still be on its way
            elif kind == 'credentials_checked':
                self._sign_in_job = None
            elif kind == 'credential_store_state':
                self._state.credential_store = payload
            elif kind == 'saved_login_restored':
                self._state.saved_login_restored = True
            elif kind == 'doctor_result':
                if payload['request_id'] == self._doctor_request:
                    self._doctor_ended()
                    self._state.doctor_report = dict(deepcopy(payload), checked_at=time(),
                                                     generation=self._doctor_generation)
            elif kind == 'monitor_update':
                previous = self._state.monitor_update
                if previous and (payload['run_id'] != previous['run_id'] or payload['revision'] < previous['revision']):
                    return
                self._state.monitor_update = deepcopy(payload)  # its stage and counts are the Monitor's, not progress_*
            elif kind == 'report_delete_result':
                try:
                    validate(event)
                except (ValueError, TypeError):
                    return
                if payload['request_id'] != self._report_delete_request:
                    return
                self._report_delete_request = None
                self._state.report_delete_pending = False
                self._set_report_state(deepcopy(payload['report_state']))
                if not self._report_delete_abandoned:
                    self._report_delete_results[payload['request_id']] = deepcopy(payload)
                self._report_delete_abandoned = False
            elif kind == 'monitor_delete_result':
                try:
                    validate(event)
                except (ValueError, TypeError):
                    return
                if payload['query_id'] != self._delete_pending:
                    return
                self._delete_pending = None
                if not self._delete_abandoned:
                    self._delete_results[payload['query_id']] = deepcopy(payload)
                self._delete_abandoned = False
            elif kind == 'monitor_history_result':
                request = self._history_requests.get(payload['query_id'])
                if (request is None or len(payload['items']) > request[1] or
                        (request[0] == 'template' and (payload['next_cursor'] is not None or
                         len(payload['items']) != (0 if payload['error'] else 1))) or
                        # A coverage page that is not an error carries its summary, and no other page does.
                        ('summary' in payload) != (request[0] == 'coverage' and payload['error'] is None) or
                        # A page of a saved target's runs by day carries its series, and no other page does.
                        ('series' in payload) != (request[0] in SERIES_KINDS and payload['error'] is None) or
                        not all(valid_monitor_history_item(request[0], item) for item in payload['items'])):
                    return
                self._history_requests.pop(payload['query_id'], None)
                self._history_pages[payload['query_id']] = deepcopy(payload)
            elif kind == 'monitor_live_page_result':
                expected = self._monitor_requests.get(payload['query_id'])
                current = self._state.monitor_update
                if (not expected or any(payload[k] != expected[k] for k in ('job_id', 'run_id', 'revision', 'offset'))
                        or len(payload['rows']) > expected['limit']
                        or not current or current['run_id'] != payload['run_id'] or current['revision'] != payload['revision']):
                    return
                self._monitor_requests.pop(payload['query_id'], None)
                self._monitor_pages[payload['query_id']] = deepcopy(payload)
            elif kind == 'monitor_live_changes_result':
                expected = self._changes_requests.get(payload['query_id'])
                current = self._state.monitor_update
                if (not expected or any(payload[key] != expected[key] for key in ('job_id', 'run_id', 'after')) or
                        len(payload['entries']) > expected['limit'] or not current or current['run_id'] != payload['run_id']):
                    return
                self._changes_requests.pop(payload['query_id'], None)
                self._changes_answers[payload['query_id']] = deepcopy(payload)
            elif kind in ('monitor_live_map_result', 'monitor_live_host_result'):
                expected = self._map_requests.get(payload['query_id'])
                current = self._state.monitor_update
                if (not expected or expected[0] + '_result' != kind or
                        any(payload[key] != value for key, value in expected[1].items()) or
                        not current or current['run_id'] != payload['run_id'] or current['revision'] != payload['revision']):
                    return
                self._map_requests.pop(payload['query_id'], None)
                self._map_answers[payload['query_id']] = deepcopy(payload)
            elif kind == 'demob_preview':
                if self._state.active_lookup_type != 'demob' or self._state.phase == 'closing':
                    return
                if self._state.phase == 'stopping':
                    self._send('demob_decline', None, {})
                    self._clear_demob()
                    self._job_ended()
                    self._state.credential_request = None
                    self._started_at = None
                    self._state.phase = 'ready'
                    return
                self._state.demob_preview = deepcopy(payload)
                previous = self._state.latest_report_state or {}
                self._set_report_state(dict(state='idle', status='idle', filename=previous.get('filename', ''),
                                            message='The site lookup was not saved as a report.',
                                            available=previous.get('available', False), saved_for_attempt=False),
                                       'demob', self._state.active_job_id)
                self._demob_expires = monotonic() + 300 if payload['token'] else 0
                self._job_ended()
                self._state.credential_request = None
                self._started_at = None
                self._state.phase = 'ready'
            elif kind == 'demob_page_result':
                expected = self._demob_requests.get(payload['query_id'])
                preview = self._state.demob_preview
                if (not expected or not preview or monotonic() >= self._demob_expires or
                        expected['token'] != preview['token'] or expected['offset'] != payload['offset'] or
                        len(payload['rows']) > expected['limit'] or
                        any((k in payload) != (k in expected) or k in expected and payload[k] != expected[k]
                            for k in ('sort_by', 'descending', 'filter_by', 'filter_text')) or
                        payload['status'] == 'ready' and payload.get('overall_total', payload['total']) != preview['row_count']):
                    return
                self._demob_requests.pop(payload['query_id'], None)
                self._demob_pages[payload['query_id']] = deepcopy(payload)
            elif kind == 'config_search_page_result':
                expected = self._config_requests.get(payload['query_id'])
                selected = self._state.results_by_type['config_search'] or {}
                demob = self._state.results_by_type['demob'] or {}
                if demob.get('job_id') == payload['job_id']:
                    selected = demob
                if (not expected or selected.get('job_id') != payload['job_id'] or
                        any(payload[k] != expected[k] for k in ('job_id', 'offset')) or
                        len(payload['rows']) > expected['limit'] or
                        any((k in payload) != (k in expected) or k in expected and payload[k] != expected[k]
                            for k in ('sort_by', 'descending', 'filter_by', 'filter_text')) or
                        (payload['status'] == 'ready' and payload.get('overall_total', payload['total']) != selected['result']['total'])):
                    return
                self._config_requests.pop(payload['query_id'], None)
                self._config_pages[payload['query_id']] = deepcopy(payload)
            elif kind == 'lookup_context':
                self._state.username, self._state.scope = payload['username'], payload['scope']
                if 'views' in payload:
                    self._state.network_views = tuple(payload['views'])
                    self._state.default_view = payload.get('default_view')
                elif 'default_view' in payload:
                    self._state.default_view = payload['default_view']
                self._signed_in()
            elif kind == 'partial_result':
                # Only the running Ping's own batches, in the order they come; a late one after the job ended, or
                # one for another tool's job, is dropped. The rows are bounded; the counts of hosts go on.
                if (job == self._state.active_job_id and self._state.active_lookup_type == 'ping' and
                        self._state.phase in {'running', 'stopping'}):
                    held = self._ping_partial
                    if held is None or held['job_id'] != job:
                        held = self._ping_partial = dict(job_id=job, rows=[], completed=0, total=0, revision=0,
                                                         bytes=0, full=False)
                    # Bounded by rows and by bytes: past either limit no batch is kept (the rows stay a run from the
                    # first, and the counts of hosts and the final result go on).
                    kept = payload['rows'][:max(0, PING_ROWS_MAX - len(held['rows']))]
                    size = sum(len(key) + len(value) for row in kept for key, value in row.items())
                    if held['full'] or held['bytes'] + size > PING_PARTIAL_BYTES_MAX:
                        held['full'] = True
                    else:
                        held['rows'].extend(deepcopy(kept))
                        held['bytes'] += size
                    held['completed'], held['total'] = payload['completed'], payload['total']
                    held['revision'] += 1
            elif kind == 'progress':
                self._state.progress_stage = payload['stage']
                self._state.progress_completed = payload.get('completed')
                self._state.progress_total = payload.get('total')
            elif kind in {'result', 'error'}:
                lookup_type = slot_type
                if lookup_type == 'names' and job:  # no tool's attempt, outcome or report is the names job's
                    self._names_said(kind, payload, job)
                elif lookup_type == 'descriptions' and job:  # nor the descriptions job's (D-201)
                    self._descriptions_said(kind, payload, job)
                elif lookup_type == 'views' and job:
                    self._state.views_outcome = (deepcopy(payload['outcome']) if kind == 'result' else
                        dict(kind='lookup_error', message=payload['message'],
                             details={'sign_in_again': payload.get('sign_in_again', False)}))
                elif kind == 'result':
                    result = payload['result']
                    if lookup_type == 'ping':
                        self._ping_runs.ended(job, result, time(), payload.get('outcome'))
                    useful = (result.get('status') == 'complete' if lookup_type in ('config_search', 'demob') else
                              bool(result.get('current_rounds')) if lookup_type == 'monitor' else
                              bool(result.get('rows')) if lookup_type in ('ip', 'ping') else
                              bool(result.get('detail_groups') or result.get('containers')))
                    if useful:
                        if lookup_type in ('config_search', 'demob'):
                            previous = self._state.results_by_type[lookup_type] or {}
                            previous_job = previous.get('job_id')
                            if previous_job:
                                for query, request in list(self._config_requests.items()):
                                    if request['job_id'] == previous_job:
                                        self._config_requests.pop(query, None)
                                for query, page in list(self._config_pages.items()):
                                    if page['job_id'] == previous_job:
                                        self._config_pages.pop(query, None)
                        self._state.results_by_type[lookup_type] = dict(job_id=job, result=deepcopy(result))
                        self._result_revisions[lookup_type] += 1
                        if lookup_type == 'subnet':
                            self._state.result = result
                            self._state.result_job_id = job
                    self._state.latest_attempt_id = job
                    self._state.latest_outcome = payload.get('outcome')
                    self._state.attempts_by_type[lookup_type]['outcome'] = deepcopy(payload.get('outcome'))
                    self._state.attempts_by_type[lookup_type]['result'] = deepcopy(result)
                    self._attempt_revisions[lookup_type] += 1
                else:
                    if not job:
                        self._state.error = payload['message']
                    if job:
                        if lookup_type == 'ping':
                            self._ping_runs.ended(job, None, time())
                        self._state.latest_attempt_id = job
                        self._state.latest_outcome = dict(kind='lookup_error', message=payload['message'],
                            matched_count=0, invalid_count=0, resolution_error_count=0, miss_count=0,
                            warning_count=0, stopped=False, details={},
                            **({'sign_in_again': True} if payload.get('sign_in_again') else {}))
                        self._state.attempts_by_type[lookup_type]['outcome'] = deepcopy(self._state.latest_outcome)
                        self._attempt_revisions[lookup_type] += 1
                        # A lookup error is not a report failure: the error stays in the attempt's outcome, and the
                        # report says nothing (the workbook, if there is one, stays available).
                        previous = self._state.latest_report_state or {}
                        self._set_report_state(dict(state='idle', status='idle', filename=previous.get('filename', ''),
                            message='', available=previous.get('available', False), saved_for_attempt=False),
                            lookup_type, job)
                if slot == 'monitor':  # only the monitor slot ends: the one-shot job, its clock and its prompt go on
                    self._monitor_ended()
                    return
                if self._started_at is not None:
                    self._state.elapsed_seconds = monotonic() - self._started_at
                    self._started_at = None
                self._job_ended()
                self._state.credential_request = None
                if not job:  # the runtime itself failed: the Monitor has ended with it
                    self._monitor_ended()
                if self._state.phase != 'closing':
                    self._state.phase = 'ready' if job else 'failed'
                    if not job:
                        self._clear_report_requests()
                        self._clear_report_availability()
                        self._doctor_ended()
            elif kind == 'report_state' and slot_type in ('names', 'descriptions', 'views'):
                return  # a names job saves nothing: whatever it says, the report's state is not its to change
            elif kind == 'report_state':
                self._set_report_state(payload['state'], slot_type, job)
                said = payload['state'].get('state')
                if said in {'saving', 'waiting'} and self._state.phase != 'closing':
                    waiting = said == 'waiting'
                    if slot == 'monitor':
                        if waiting or self._state.monitor_phase != 'stopping':  # a stopped Monitor still saves
                            self._state.monitor_phase = 'saving'
                        self._state.monitor_save_waiting = waiting
                        self._state.monitor_saving = True
                    elif slot == 'oneshot':
                        if self._state.phase != 'stopping':
                            self._state.phase = 'saving'
                        self._state.save_waiting = waiting
            elif kind == 'report_snapshot' and payload['request_id'] not in self._report_requests:
                # Released before it was ready: nobody will download it, so the file goes now. The worker has
                # finished preparing it, though, which is what report_snapshot_pending stands for.
                self._workbook_snapshots.discard(payload['request_id'])
                self._state.report_snapshot_pending = bool(self._workbook_snapshots)
                if 'path' in payload:
                    _remove_file(payload['path'])
            elif kind == 'report_snapshot':
                self._report_requests.remove(payload['request_id'])
                self._workbook_snapshots.discard(payload['request_id'])
                self._state.report_snapshot_pending = bool(self._workbook_snapshots)
                public = {'request_id': payload['request_id']}
                if 'path' in payload:
                    from pathlib import Path
                    self._report_paths[payload['request_id']] = payload['path']
                    public.update(status='ready', filename=payload.get('filename', Path(payload['path']).name))
                else:
                    public.update(status='failed', error=payload.get('error', 'Report snapshot failed'))
                self._state.report_snapshot = public
                self._report_completions[payload["request_id"]] = deepcopy(public)
            elif kind == 'closed':
                self._clear_report_requests()
                self._clear_demob()
                self._state.demob_discovery = None
                self._state.results_by_type['demob'] = None
                # IPC acknowledges resource cleanup, not process termination.
                # The reader publishes closed after its sole child join below.
                self._state.phase = 'closing'
                self._clear_report_availability()
                self._doctor_ended()
                self._monitor_requests.clear()
                self._monitor_pages.clear()
                self._map_requests.clear()
                self._map_answers.clear()
                self._changes_requests.clear()
                self._changes_answers.clear()
                self._config_requests.clear()
                self._config_pages.clear()
                self._state.results_by_type['config_search'] = None
                self._delete_pending = None
                self._delete_results.clear()
                self._history_requests.clear()
                self._history_pages.clear()
                self._state.monitor_update = None
                self._report_paths.clear()
                self._report_completions.clear()
                self._report_streams.clear()
                self._last_requests.clear()
                self._job_ended()
                self._monitor_ended()

    def _receive(self):
        try:
            while True:
                event = decode(self._connection.recv_bytes())
                self._accept(event)
                if event['kind'] == 'closed':
                    break
        except (EOFError, OSError, ValueError):
            with self._lock:
                self._disconnected = True
                self._clear_report_requests()
                self._clear_demob()
                self._state.demob_discovery = None
                self._state.results_by_type['demob'] = None
                self._config_requests.clear()
                self._config_pages.clear()
                self._state.results_by_type['config_search'] = None
                self._last_requests.clear()
                if self._state.phase != 'closed':
                    self._state.phase = 'failed'
                    self._clear_report_availability()
                    self._doctor_ended()
                    self._state.error = 'Worker connection closed unexpectedly. Relaunch to start a new session.'
                    self._job_ended()
                    self._monitor_ended()
                    self._state.credential_request = None
        finally:
            with self._lock:
                self._disconnected = True
            self._connection.close()
            self._process.join()
            with self._lock:
                self._reader_finished = True
                if self._state.phase == 'closing':
                    self._state.phase = 'closed'
                    self._state.error = None
