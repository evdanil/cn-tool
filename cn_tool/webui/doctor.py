"""Check setup: the checks of ``cn doctor`` run by the worker, without a console (plan, "R4-09 design note").

The worker side and the wire: ``answer`` runs ``setup.doctor_checks`` on a copy of the runtime's context that asks
nobody (``NoPrompt``) and turns its rows into ``{name, status, detail, settings_section}`` that are safe to show (no
password, no login inside a URL); ``valid`` is the protocol's check of the command and its result. Pure apart from
``answer``/``run``, which import the checks inside the function: no web stack.
"""
import json
import re
from contextlib import ExitStack, contextmanager

from cn_tool.core.interaction import AuthenticationRequired

STATUSES = ('ok', 'warning', 'error', 'off', 'info', 'skipped')
ANSWERS = ('done', 'busy', 'failed')
ROWS_MAX = 32
NAME_MAX = 64
DETAIL_MAX = 1024
MESSAGE_MAX = 512
SECTION_MAX = 32
PAYLOAD_MAX = 64 * 1024
# The sections of the Settings page (``config_editor.catalogue``, the page's ``settings_catalogue``; a test holds the two together).
SECTIONS = frozenset((
    'api', 'logging', 'report', 'config_repo', 'gpg', 'auth', 'cache', 'ping', 'theme', 'webui', 'ssh', 'site', 'ad',
    'email', 'sdwan_yaml_search', 'config_analyzer', 'stats'))
# A check's own section, when its text names none.
CHECK_SECTIONS = {
    'Infoblox API': 'api', 'Credentials': 'auth', 'Infoblox WAPI': 'api', 'Site attribute': 'site',
    'Network view': 'api', 'Config Repo': 'config_repo', 'Active Dir': 'ad', 'Cache': 'cache', 'Ping probes': 'ping',
    'Theme': 'theme',
}
SIGN_IN_NEEDED = 'needs a sign-in: run a Subnets or IP lookup and sign in, then check again'
REFUSED = ("the password for {user} was refused in this window: it is not sent again; select Sign in again on a "
           "Subnets or IP page, then check again")
BUSY = 'Check setup can run when no lookup is running. Try again when it finishes.'
FAILED = 'Check setup failed. Check the application logs.'
RUNNING = 'Check setup is running. Try again when it finishes.'
HIDDEN = '(hidden)'
# What cn doctor says for a terminal, in the browser's words (``_web_words``): the command line's output never changes.
WEB_WORDS = (
    (re.compile(r'^will be asked for \(terminal'), 'will be asked for (sign-in dialog'),
    (re.compile(r'run cn init to create '), 'select Create file in Settings to create '),
    (re.compile(r"use --view (.+?), or set (\[api\] network_view)"), r'set \2 = \1'),
    (re.compile(r'no DNS view: cn fqdn finds only its host records'), 'no DNS view: a name lookup finds only host records'),
)
_KEY = re.compile(r'\[([a-z_]+)\] ')
# A URL to its end (whitespace, a bracket or a quote): its login is what comes before the last "@" of the part ahead of
# a query or a fragment, so a password with "/" or "@" in it is hidden whole (``safe_text``).
_URL = re.compile(r'''(?i)\b([a-z][a-z0-9+.-]*://)([^\s()<>"']+)''')
_IDENTIFIER = re.compile(r'[a-z_]*')


class SignInNeeded(Exception):
    """A login would have to be asked for: Check setup asks nobody."""


class NoPrompt:
    """The credential interaction of Check setup: nothing is ever asked, and a failure is a row, never an exit."""

    def prompt(self, request):
        raise SignInNeeded()

    def fail(self, code, message):
        raise AuthenticationRequired(code, message)


def settings_section(name, text):
    """The section of the Settings page that holds what a row is about: the first ``[section]`` its text names when
    the page has it, else the check's own; '' for none (the Config file row: Settings itself creates the file)."""
    for match in _KEY.finditer(text or ''):
        if match.group(1) in SECTIONS:
            return match.group(1)
    if name == 'Credentials' and 'GPG' in (text or ''):
        return 'gpg'
    return CHECK_SECTIONS.get(name, '')


def safe_text(text, secrets=()):
    """``text`` fit to show in the browser: a login inside a URL (``https://user:pass@host``) becomes ``…@``, each of
    ``secrets`` (four characters or more) becomes ``(hidden)``, and the whole is cut at ``DETAIL_MAX``."""
    text = _URL.sub(_without_login, str(text or ''))
    for secret in sorted({secret for secret in secrets if isinstance(secret, str) and len(secret) >= 4},
                         key=len, reverse=True):
        text = text.replace(secret, HIDDEN)
    text = text.encode('utf-8', 'replace').decode('utf-8')  # a lone surrogate (from a grid's text) cannot be sent
    return text if len(text) <= DETAIL_MAX else text[:DETAIL_MAX - 1] + '…'


def _without_login(match):
    rest = match.group(2)
    ahead = re.split(r'[?#]', rest, maxsplit=1)[0]
    at = ahead.rfind('@')
    return match.group(0) if at < 0 else match.group(1) + '…' + rest[at:]


def secrets_of(*contexts):
    """Every password the worker knows: the contexts' TACACS and Infoblox passwords, the values of the configured
    password variables, and ``[email] password``."""
    import os
    from cn_tool.utils.config import env_name

    found = []
    for ctx in contexts:
        account = getattr(ctx, 'infoblox_credentials', None)
        found += [getattr(ctx, 'password', ''), getattr(account, 'password', '')]
        cfg = getattr(ctx, 'cfg', {}) or {}
        found.append(cfg.get('email_password', ''))
        for key in ('auth_device_password_var', 'auth_infoblox_password_var'):
            try:
                found.append(os.environ.get(env_name(cfg, key), ''))
            except (TypeError, ValueError):
                continue
    return [secret for secret in found if secret]


def _wapi(ctx, refused=lambda user, password: False):
    """The WAPI check, asking nobody: a login that would be asked for skips it; a refusal to sign in is its row; a
    login this window already saw refused (``refused(user, password)``) is not sent again."""
    from cn_tool.modules import setup
    from cn_tool.modules.setup import HealthCheck, _Live, _wapi_check

    try:
        user, password = setup.ensure_infoblox_auth(ctx)
        if password and refused(user, password):
            return _Live(HealthCheck('Infoblox WAPI', 'skipped', REFUSED.format(user=user)))
        return _wapi_check(ctx)
    except SignInNeeded:
        return _Live(HealthCheck('Infoblox WAPI', 'skipped', SIGN_IN_NEEDED))
    except AuthenticationRequired as refusal:
        message = str(refusal.message).removeprefix('cn: ').replace('\\[', '[')
        return _Live(HealthCheck('Infoblox WAPI', 'error', message), invalid=refusal.code == 2,
                     failed=refusal.code != 2)


def web_words(text):
    """A row of cn doctor in the browser's words: the sign-in dialog, Settings, the setting (``WEB_WORDS``)."""
    for pattern, words in WEB_WORDS:
        text = pattern.sub(words, text)
    return text


def _row(check, secrets):
    text = web_words(check.text)
    return dict(name=check.check[:NAME_MAX], status=check.status, detail=safe_text(text, secrets),
                settings_section=settings_section(check.check, text))


def refusals(runtime):
    """``refused(user, password)``: whether this window saw Infoblox refuse that login (the lookups' fingerprints,
    ``lookup_scope``, and the shared client's breaker), so Check setup does not send it again."""
    from cn_tool.utils import api
    from .lookup_scope import _was_refused

    breaker = getattr(api.get_infoblox_client(), '_refused', None)

    def refused(user, password):
        from cn_tool.core.base import Credentials
        if breaker is not None and (breaker.username, breaker.password) == (user, password):
            return True
        return runtime is not None and hasattr(runtime, '_webui_refusal_key') and _was_refused(
            runtime, Credentials(user, password))
    return refused


@contextmanager
def _one_attempt_each():
    """Every Infoblox request of Check setup is one attempt on a client of its own: the shared session's adapter
    retries a transient error three times with a back-off (``api._build_http_adapter``), which would make one
    unresponsive grid take minutes, and a 401 here must not trip the lookups' breaker (``InfobloxClient._refused``).
    The one-shot slot is held meanwhile, so no lookup uses the session (a Monitor never does)."""
    from requests.adapters import HTTPAdapter
    from cn_tool.utils import api

    previous_adapter = api.session.get_adapter('https://')
    previous_client = api._INFOBLOX_CLIENT
    api.session.mount('https://', HTTPAdapter(max_retries=0, pool_connections=1, pool_maxsize=1))
    api._INFOBLOX_CLIENT = api.InfobloxClient(api.session)
    try:
        yield
    finally:
        api._INFOBLOX_CLIENT = previous_client
        api.session.mount('https://', previous_adapter)


def run(ctx, runtime=None):
    """The rows of Check setup for the runtime's context ``ctx``. It is not changed: the checks run on a copy that
    asks nobody, one attempt per request, and the HTTP session's login, which a login writes, is put back."""
    import copy
    from cn_tool.modules.setup import doctor_checks

    probe = copy.copy(ctx)
    probe.interaction = NoPrompt()
    live = bool(ctx.cfg.get('infoblox_enabled'))
    with ExitStack() as stack:
        if live:
            from cn_tool.utils import api
            before = api.session.auth
            refused = refusals(runtime)
            stack.callback(setattr, api.session, 'auth', before)
            stack.enter_context(_one_attempt_each())
        else:
            def refused(user, password):
                return False
        report = doctor_checks(probe, wapi_check=lambda ctx: _wapi(ctx, refused))
    secrets = secrets_of(ctx, probe)
    return [_row(check, secrets) for check in report.checks][:ROWS_MAX]


def failed(request_id):
    """The answer of a check that could not be completed or sent."""
    return dict(request_id=request_id, status='failed', message=FAILED, checks=[])


def answer(ctx, request_id, runtime=None):
    """The ``doctor_result`` payload of one run; a check that raises, or exits, is ``failed`` (the log has why)."""
    try:
        checks = run(ctx, runtime)
    except BaseException:  # SystemExit included: the worker must always answer, or the session waits for ever
        ctx.logger.exception('Check setup failed')
        return failed(request_id)
    return dict(request_id=request_id, status='done', message='', checks=checks)


def refused(request_id):
    """The answer to a ``doctor`` the worker cannot admit now (the one-shot slot is busy, or the session is not ready)."""
    return dict(request_id=request_id, status='busy', message=BUSY, checks=[])


def _text(value, low, high):
    return isinstance(value, str) and low <= len(value) <= high


def _valid_row(row):
    return (isinstance(row, dict) and set(row) == {'name', 'status', 'detail', 'settings_section'} and
            _text(row['name'], 1, NAME_MAX) and row['status'] in STATUSES and _text(row['detail'], 0, DETAIL_MAX) and
            _text(row['settings_section'], 0, SECTION_MAX) and _IDENTIFIER.fullmatch(row['settings_section']) is not None)


def valid(kind, payload):
    """The protocol's check of ``doctor`` (``{request_id}``) and ``doctor_result``; the caller checks the field set."""
    request_id = payload.get('request_id')
    if not (_text(request_id, 1, 128) and request_id.isascii() and request_id.isprintable()):
        return False
    if kind == 'doctor':
        return True
    checks = payload.get('checks')
    try:
        size = len(json.dumps(payload, ensure_ascii=False).encode('utf-8'))
    except (TypeError, ValueError):  # a lone surrogate, or a value JSON cannot write: refused, never raised
        return False
    return (payload.get('status') in ANSWERS and _text(payload.get('message'), 0, MESSAGE_MAX) and
            isinstance(checks, list) and len(checks) <= ROWS_MAX and all(_valid_row(row) for row in checks) and
            (payload['status'] == 'done' or not checks) and size <= PAYLOAD_MAX)


def unavailable(state):
    """Why Check setup cannot run now, in words for the page, or '' when it can (or when nothing can: the session has
    ended). It needs the session ready with no one-shot job: a Monitor does not matter."""
    from . import texts

    if state is None or state.phase in ('closing', 'closed', 'failed'):
        return ''
    if state.phase == 'ready' and not state.active_job_id:
        return ''
    # Every job of the one-shot slot, the Infoblox names lookup among them (R4-08): it has no page, but it has a name.
    if state.phase in ('running', 'stopping', 'saving') and state.active_lookup_type in texts.JOB_NAMES:
        doing = {'running': 'is running', 'stopping': 'is stopping', 'saving': 'is saving'}[state.phase]
        return f'{texts.JOB_NAMES[state.active_lookup_type]} {doing}. Check setup is available once it has finished.'
    if state.phase == 'setup_required':
        return 'Check setup needs the settings to load: correct them, then select Retry setup.'
    return 'Check setup is available once the application has started.'
