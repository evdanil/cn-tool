"""The words and the states of "Add Infoblox names" (R4-08c/d): what the names bar of the Ping and the Monitor page
says, what a cell holds, and what the page's polite region says when a names job ends.

Pure (no NiceGUI): ``names_bar.NamesBar`` draws what ``bar_state`` answers. Design: the addendum
``docs/plans/webui-r4-08cd-pages.md`` (1.2 the words, 1.4 the states, 1.6 the cells).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import names_lookup, texts

GROUP = 'Infoblox names'
BOX = 'Add Infoblox names'
HELPER = 'Asks Infoblox for the name and description of each address. It may ask you to sign in.'
NOT_SET_UP = 'Infoblox is not set up.'  # setup_card.CARD_STATUS (a test holds the two together)
VIEW_LABEL = 'Network view'
LIST_VIEWS = 'List views'
ALL_VIEWS = 'All network views'
CHOOSE_VIEW = 'Choose a network view'
LISTING_VIEWS = 'Listing network views…'
VIEWS_UNAVAILABLE = 'Network views could not be listed.'
START_HELPER = ('Looks up the name and description of each address after the first round, while this page is open. '
                'It may ask you to sign in.')
PING_START_HELPER = 'Looks up names and descriptions after the next Ping finishes. It may ask you to sign in.'
SET_DEFAULT = 'Set the default in Settings'
MONITOR_HELP = ('Add Infoblox names looks up the name and description of each address in the selected network view. '
                'The start form asks once, after the first complete round, while this page is open. Set the starting '
                'choice in Settings with [webui] monitor_names. The lookup may ask you to sign in. '
                'The run records these names with its rounds. View rounds on the History tab shows them, and '
                'Download table (CSV) includes them when shown.')
OPEN_SETTINGS = 'Open Settings'  # setup_card.OPEN_SETTINGS
LOOKING = 'Looking up names…'
STOPPING = 'Stopping the names lookup…'
READY = 'Names can be looked up now.'
NO_ADDRESS = 'This result has no address to look up.'
CLEARED = 'Names were cleared: the settings were read again.'
REPLACED = 'Names were not added: this result has been replaced.'
STOP, STOP_NAME = 'Stop', 'Stop Infoblox names lookup'
REST, LOOK, REFRESH = 'Look up the rest', 'Look up names', 'Refresh names'
SIGN_IN_AGAIN = 'Sign in again'  # outcome.SIGN_IN_AGAIN
NAME, DESCRIPTION = 'Infoblox name', 'Description'  # the column headings, the row keys of Ping and the popup's labels
NO_RECORD, UNUSED, NO_NAME = names_lookup.NO_RECORD, 'unused', 'no name'
WORDS = (NO_RECORD, UNUSED, NO_NAME)  # what the name cell says when there is no name: values, drawn muted
DEFERRED = 'Infoblox names are ready. Move focus away from the current results to add them.'
HELP = ('Add Infoblox names asks Infoblox for the name and description of each address of the result. It is off until '
        'you select it, it may ask you to sign in, and other lookups wait while it runs. Names are not saved to the '
        'report: use Download table (CSV) to keep them. A Monitor whose names were looked up records them with its '
        'rounds, and View rounds on the History tab shows them.')
CELL_MAX = 1024  # characters of a cell (a join over many network views can pass one record's cut)
KEPT = 16  # job ids a tab remembers
_WAIT = 'Names can be looked up when it has finished.'
# The session can take work (controller.USABLE; a test holds the two together).
USABLE = ('ready', 'running', 'stopping', 'saving')


@dataclass
class Tab:
    """The tab's own choice, kept across a visit to another tool and gone with a reload (``scope.tab_state``):
    ``on`` is the box (Ping starts off and the Monitor follows Settings); ``view`` is the network view's
    picker value. ``auto`` says whether a result of a run started in this tab is
    looked up by itself (suspended when a lookup added nothing, until the user asks again); ``asked`` the results
    (their job ids) this tab asked names for and ``started`` the runs it started; ``generation`` the settings'
    generation when names were last on screen; ``ended`` the last names job whose end this tab has taken note of."""
    on: bool = False
    view: str = 'default'
    chosen: bool = False
    view_chosen: bool = False
    views_job: object = None
    views_at_start: dict = field(default_factory=dict)  # Monitor job id to its first automatic lookup's picker key
    ping_start_on: bool | None = None  # an explicit choice in the Ping form, waiting for Run
    ping_start_run: tuple[str, bool] | None = None  # the accepted Ping and its choice, waiting for its results
    auto: bool = True
    asked: list = field(default_factory=list)
    started: list = field(default_factory=list)
    generation: object = None
    ended: object = None


def remember(jobs, job):
    """Keep ``job`` as the newest of ``jobs`` (at most ``KEPT``)."""
    if job in jobs:
        jobs.remove(job)
    jobs.append(job)
    del jobs[:-KEPT]


@dataclass(frozen=True)
class Counts:
    """What the session knows of the addresses of the result on screen."""
    total: int = 0      # distinct addresses of the result
    known: int = 0      # of those, the ones that were looked up (with or without a record)
    pending: int = 0    # of the known, those with a description that has not been read yet
    described: int = 0  # of the known, those with a description
    oldest: object = None  # when the oldest answer on screen was given (wall clock), or None

    @property
    def missing(self):
        """Whether a lookup would still add something."""
        return self.known < self.total or self.pending > 0


def counts(addresses, entries):
    """``Counts`` of ``addresses`` (canonical, distinct) against ``entries`` (``SessionController.names``)."""
    known = pending = described = 0
    oldest = None
    for address in addresses:
        entry = entries.get(address)
        if entry is None:
            continue
        known += 1
        oldest = entry['at'] if oldest is None else min(oldest, entry['at'])
        records = entry.get('records') or ()
        pending += any(record.get('comment') is None for record in records)
        described += any(record.get('comment') for record in records)
    return Counts(len(addresses), known, pending, described, oldest)


def cells(entry):
    """The two cells of an address: ``{'name', 'description'}`` (addendum 1.6).

    Not looked up: both empty. No record: ``no record``. Records without a name: ``unused`` when every one is
    UNUSED, else ``no name``. Several network views are joined by ``names_lookup.cells``. Cut at ``CELL_MAX``."""
    if entry is None:
        return dict(name='', description='')
    records = entry.get('records') or []
    if not records:
        return dict(name=NO_RECORD, description='')
    joined = names_lookup.cells(entry)
    name, description = joined['name'][:CELL_MAX], joined['description'][:CELL_MAX]
    if not name:
        if all(str(record.get('status') or '').strip().upper() == 'UNUSED' for record in records):
            return dict(name=UNUSED, description='')
        name = NO_NAME
    return dict(name=name, description=description)


def is_word(text):
    """Whether a name cell holds one of the three words and no name."""
    return text in WORDS


def failed_line(count):
    return f"{texts.plural(count, 'address', 'addresses')} could not be looked up."


def unreadable_line(labels):
    """The object types whose descriptions the login may not read (``names_describe.Reader.note``), as a sentence."""
    if not isinstance(labels, (list, tuple)):
        return ''
    labels = [str(label) for label in labels if label]
    if not labels:
        return ''
    listed = labels[0] if len(labels) == 1 else f"{', '.join(labels[:-1])} and {labels[-1]}"
    return f'Descriptions of {listed} could not be read with this login.'


def _outcome(state):
    return (state or {}).get('outcome') or {}


def _reason(state):
    """Why the job of ``state`` did not add everything, as a sentence, or ''."""
    outcome = _outcome(state)
    ended = (outcome.get('details') or {}).get('ended')
    if ended in (None, 'done'):
        if ended is None and outcome.get('kind') == 'stopped':
            return 'The lookup was stopped.'
        failed = len((state or {}).get('failed') or ())
        return failed_line(failed) if failed else ''
    return texts.names_ended(outcome)


def reason(state):
    """``_reason``, for the saved round's names (``monitor_round_names``, D-202)."""
    return _reason(state)


def not_added(state, lead):
    """``_not_added``, for the saved round's names (``monitor_round_names``, D-202)."""
    return _not_added(state, lead)


def _not_added(state, lead):
    outcome = _outcome(state)
    if (outcome.get('details') or {}).get('ended') is None and outcome.get('kind') == 'lookup_error':
        message = str(outcome.get('message') or '').strip().rstrip('.')
        return f'{lead}: {message}.' if message else f'{lead}.'
    reason = _reason(state)
    return f'{lead}. {reason}' if reason else f'{lead}.'


def nothing_added(state):
    """Whether the names job of ``state`` ended without asking Infoblox for anything it could keep: an error before
    it began, a stop (a cancelled sign-in is one), a Monitor that is gone. The tab then stops asking by itself."""
    outcome = _outcome(state)
    return bool(state) and (outcome.get('kind') in ('lookup_error', 'stopped')
                            or (outcome.get('details') or {}).get('ended') == 'gone')


def from_view(view):
    if view is None:
        return ''
    return f'in network view {view}' if view else 'in all network views'


def view_line(state, view):
    if state and state.get('view') == view and state.get('scope'):
        return state['scope']
    where = from_view(view)
    return f'Infoblox names {where}.' if where else ''


def no_records_hint(state):
    if state and state.get('no_records_hint'):
        return f"No records in network view {state['view']}. Choose another network view."
    return ''


def busy(snapshot):
    """Whether the one-shot slot cannot take a names job now (``SessionController._one_shot_admitted``)."""
    return bool(snapshot.phase != 'ready' or snapshot.active_job_id or snapshot.report_delete_pending
                or getattr(snapshot, 'doctor_pending', False))


def busy_line(snapshot):
    """Why names cannot be looked up now: whose job holds the slot."""
    if snapshot.active_job_id or snapshot.phase != 'ready':
        name = texts.JOB_NAMES.get(snapshot.active_lookup_type)
        lead = f'{name} is running.' if name else 'Another lookup is running.'
    elif getattr(snapshot, 'doctor_pending', False):
        lead = 'Check setup is running.'
    else:
        lead = 'The report is being deleted.'
    return f'{lead} {_WAIT}'


def _looked(found, now):
    from .monitor_text import moment
    return f'looked up {moment(found.oldest, now, seconds=False)}' if found.oldest is not None else ''


def _of(found):
    return f"{texts.fmt_count(found.known)} of {texts.plural(found.total, 'address', 'addresses')}"


@dataclass(frozen=True)
class Bar:
    """What the names bar shows. ``line`` None leaves the line as it is; ``button`` is '' (none), ``STOP`` or one of
    the action labels, ``enabled`` whether it can be pressed; ``box`` whether the checkbox is enabled and ``ticked``,
    when not None, the value it shows whatever the tab's choice is; ``link`` asks for the Open Settings link."""
    row: int
    line: object = None
    button: str = ''
    enabled: bool = True
    box: bool = True
    ticked: object = None
    link: bool = False


def bar_state(*, on, state, snapshot, counts, result_job=None, forgotten=False, note='', now=None):
    """The bar of one tool in one tab (addendum 1.4; the first row that matches wins).

    ``on`` is the tab's box, ``state`` the session's ``names_state(tool)``, ``snapshot`` the session's snapshot,
    ``counts`` the ``Counts`` of the result on screen and ``result_job`` its job; ``forgotten`` says the settings were
    read again since this tab last showed names; ``note`` is a line of the tab's own last request (``REPLACED``)."""
    if snapshot.phase not in USABLE:
        return Bar(1, box=False)
    if state and state.get('running'):
        if snapshot.phase == 'stopping':
            return Bar(2, STOPPING, STOP, enabled=False)
        done, total = snapshot.progress_completed, snapshot.progress_total
        own = snapshot.active_job_id == state.get('job_id') and type(done) is int and type(total) is int
        return Bar(2, f'{LOOKING} {texts.fmt_count(done)} of {texts.fmt_count(total)}' if own else LOOKING, STOP)
    if snapshot.infoblox_configured is False:
        return Bar(3, NOT_SET_UP, box=False, ticked=False, link=True)
    if not on:
        return Bar(4, HELPER)
    waiting = busy(snapshot)
    if not counts.total:
        return Bar(8, NO_ADDRESS)
    if note:
        return Bar(7, note, LOOK, enabled=not waiting)
    last = state if state and state.get('for_job_id') == result_job else None  # a job for an older result says nothing
    said_why = last is not None and bool(_reason(last) or _outcome(last).get('kind') == 'lookup_error')
    if forgotten and not counts.known and not said_why:  # (a lookup asked since the reload speaks for itself)
        return Bar(5, CLEARED, LOOK, enabled=not waiting)
    if counts.missing and waiting:
        lead = f'Names for {_of(counts)}. ' if counts.known else ''
        return Bar(6, lead + busy_line(snapshot), REST if counts.known else LOOK, enabled=False)
    if not counts.known:
        if said_why:
            again = bool(_outcome(last).get('sign_in_again'))
            return Bar(7, _not_added(last, 'Names were not added'), SIGN_IN_AGAIN if again else LOOK)
        return Bar(8, READY, LOOK)
    unreadable = unreadable_line((_outcome(last).get('details') or {}).get('unreadable')) if last else ''
    if counts.missing:
        lead = f'Names for {_of(counts)}' if counts.known < counts.total else 'Names added'
        pending = (f"Descriptions are not read yet for {texts.plural(counts.pending, 'address', 'addresses')}."
                   if counts.pending else '')
        parts = [f"{lead} · {_looked(counts, now)}.", _reason(last) if last else '', unreadable, pending]
        return Bar(9, ' '.join(part for part in parts if part), REST)
    line = f'Names added · {_looked(counts, now)}'
    return Bar(10, f'{line}. {unreadable}' if unreadable else line, REFRESH)


def said(state, counts):
    """What the page's polite region says once when the names job of ``state`` has ended (addendum 1.2, P14)."""
    if not state:
        return ''
    if not counts.known:
        return _not_added(state, 'Infoblox names were not added')
    if counts.known >= counts.total:
        return 'Infoblox names added.'
    return ' '.join(part for part in (f'Infoblox names added for {_of(counts)}.', _reason(state)) if part)
