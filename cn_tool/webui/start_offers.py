"""
The Start box (R4-04, tracker S7): what a text is, and which tools fit it. Pure: no web stack.

The box is optional and off by default (``[webui] omnibox``). ``read(text, site_pattern)`` reads the text with the one
tokenizer (``cn_tool.utils.target_text.parse``, once per grammar, without expanding ranges) and answers the tools that
would take some of it, best fit first, each with what it would be given. Nothing here starts anything: an offer is a
prefill (owner decision D5), and each tool's own validation stays the authority.

Design: ``docs/plans/webui-r4-04-omnibox.md``.
"""
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Tuple

from cn_tool.utils.target_text import parse
from cn_tool.utils.validation import is_valid_site

from .lookup_inputs import handoff_entry
from .target_preview import MAX_BYTES, too_long

SOURCE = 'the Start box'  # where a handoff says its targets came from
LOOKUPS = ('subnet', 'ip', 'ping', 'monitor')
#: The page of each tool, the words of its offer and what its page calls the action.
TOOL_NAMES = {'subnet': 'Subnets', 'ip': 'IP', 'ping': 'Ping', 'monitor': 'Monitor',
              'config_search': 'Configuration Search', 'demob': 'Site Demobilization'}
ROUTES = {'subnet': '/', 'ip': '/ip', 'ping': '/ping', 'monitor': '/monitor', 'config_search': '/config-search',
          'demob': '/demobilization'}
# Configuration Search's own limits (config_page.submit): past them the page refuses the text, so it is not offered.
SEARCH_MAX_LINES = 200
SEARCH_MAX_LINE = 1024
SEARCH_MIN_TERM = 5  # config_search.parse_search_inputs: a shorter keyword is refused unless it is a site code
LABEL_TERM = 40  # a single search term or site code is named on its button up to this length
TOO_LONG = (f'Too long to read here (over {MAX_BYTES // 1024} KiB). Paste it into the Targets box of the tool instead: '
            'it reads any size.')
NOTHING = 'No tool takes this text as it is.'
SEARCH_TEXT = 'Read as search text.'
SITE_TEXT = 'Read as a site code.'
#: The tools that ask Infoblox (``setup_card.NEEDS_INFOBLOX``; a test pins them equal): not offered while it is not set up.
NEEDS_INFOBLOX = ('subnet', 'ip', 'demob')
NEEDS_SETUP = 'Subnets, IP and Check site are offered once Infoblox is set up (Settings).'
SITE_MAX = 64  # the longest word that is tried as a site code (the default rule's own limit): nothing longer is matched
# The three common spellings of a MAC address: aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF and aabb.ccdd.eeff.
_MAC = re.compile(r'(?:[0-9A-Fa-f]{2}([:-]))(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}')


@dataclass(frozen=True)
class Offer:
    """One tool that fits. ``lines`` is what its box is given (one item per line); ``left_out`` counts the items of the
    text it does not take; ``what`` names what is handed over, for the tool's note ("3 targets")."""
    tool: str
    label: str
    lines: Tuple[str, ...]
    left_out: int = 0
    what: str = ''

    @property
    def note(self):
        """The line beside the button, '' when the tool takes everything."""
        if not self.left_out:
            return ''
        items = 'item' if self.left_out == 1 else 'items'
        return f"Leaves out {self.left_out:,} {items} that {TOOL_NAMES[self.tool]} does not take."

    def entry(self):
        """The handoff entry of this offer (``lookup_inputs.handoff_banner`` reads it)."""
        if self.tool in LOOKUPS:
            return handoff_entry(self.tool, list(self.lines), SOURCE)
        return json.dumps(dict(count=len(self.lines), source=SOURCE, what=self.what))


@dataclass(frozen=True)
class Reading:
    """What the box holds: the line under it and the offers, best fit first (the first is what Ctrl+Enter chooses).
    ``note`` says why tools that would fit are not offered (Infoblox is not set up)."""
    summary: str = ''
    offers: Tuple[Offer, ...] = ()
    note: str = ''


def _plural(count, one, many):
    return f"{count:,} {one if count == 1 else many}"


def _noun(tokens):
    kinds = {token.kind for token in tokens}
    for kind, one, many in (('address', 'address', 'addresses'), ('network', 'subnet', 'subnets'), ('name', 'name', 'names'),
                           ('range', 'range', 'ranges')):
        if kinds == {kind}:
            return one, many
    return 'target', 'targets'


def is_mac(word):
    """True for a MAC address in one of its three common spellings."""
    return _MAC.fullmatch(word) is not None


def site_rule(site_pattern):
    """The configured site pattern, or '' when none is set or it is no regular expression: an invalid pattern counts
    as not configured (``validation`` falls back to the default rule for it, and so does the order of the offers)."""
    pattern = (site_pattern or '').strip()
    try:
        re.compile(pattern)
    except re.error:
        return ''
    return pattern


def _is_site(word, pattern):
    """``word`` is a site code. The pattern is the user's own and is matched in the web process, so the candidate is
    bounded first: a word over ``SITE_MAX`` characters is never matched."""
    return 0 < len(word) <= SITE_MAX and is_valid_site(word, pattern)


def _understood(parsed):
    """The distinct targets of a parse: not unknown, not ignored, and not a MAC address (Ping would read
    ``aabb.ccdd.eeff`` as a host name)."""
    return list({token.text: token for token in parsed.tokens
                 if token.kind not in ('unknown', 'ignored') and not is_mac(token.source)}.values())


def _lookup_offer(tool, parsed):
    understood = _understood(parsed)
    if not understood:
        return None
    count = _plural(len(understood), *_noun(understood))
    label = {'subnet': f'Look up {count} in Subnets', 'ip': f'Look up {count} in IP', 'ping': f'Ping {count}',
             'monitor': f'Monitor {count}'}[tool]
    kept = {token.text for token in understood}
    left_out = sum(1 for token in parsed.tokens if token.kind in ('unknown', 'ignored') or token.text not in kept)
    return Offer(tool, label, tuple(token.text for token in understood), left_out, _plural(len(understood), 'target', 'targets'))


def _is_ip(text):
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def _short(text):
    return text if len(text) <= LABEL_TERM else text[:LABEL_TERM - 1] + '…'


def _search_offer(lines, pattern):
    """Configuration Search takes lines (a network, an address, a site code or a regular expression each), as typed."""
    if not lines or len(lines) > SEARCH_MAX_LINES or any(len(line) > SEARCH_MAX_LINE for line in lines):
        return None
    if not any(len(line) >= SEARCH_MIN_TERM or _is_ip(line) or (pattern and _is_site(line, pattern)) for line in lines):
        return None
    label = f'Search configurations for {_short(lines[0])}' if len(lines) == 1 else \
        f'Search configurations for {len(lines):,} lines'
    return Offer('config_search', label, tuple(lines), 0, _plural(len(lines), 'search term', 'search terms'))


def _site_offer(lines, pattern):
    """One word that is a site code: by the configured rule (``[site] code_pattern``), or, without one, a word with no
    dot that is not a number (the default rule takes almost any word). Never an address, a network or a MAC address."""
    if len(lines) != 1 or len(lines[0].split()) != 1:
        return None
    word = lines[0]
    if _is_ip(word) or is_mac(word) or not _is_site(word, pattern):
        return None
    if not pattern and ('.' in word or word.isdigit()):
        return None
    return Offer('demob', f'Check site {_short(word)}', (word,), 0, 'A site code')


def _order(parsed):
    """The lookup tools in the order of fit for the kinds the text holds: a subnet goes to Subnets first, a name to
    Ping, plain addresses to IP."""
    kinds = {token.kind for token in _understood(parsed)}
    if 'network' in kinds:
        return ('subnet', 'ping', 'monitor', 'ip')
    if kinds and kinds <= {'name'}:
        return ('ping', 'monitor', 'subnet', 'ip')
    return ('ip', 'subnet', 'ping', 'monitor')


def _bare_words(parsed):
    """True when all the text gives Ping is names without a dot (``interface Vlan30``, ``SYD01``): such a text is more
    likely something to search for than hosts, so Configuration Search comes first."""
    understood = _understood(parsed)
    return bool(understood) and all(token.kind == 'name' and '.' not in token.text for token in understood)


def _summary(first, parsed, lines, hosts):
    """The line under the box, in the words of the first offer: the summary of that tool's own grammar (a /8 is a
    subnet for Subnets and not understood by Ping), so the line never contradicts the button under it."""
    if first is None:
        return NOTHING
    if first.tool in LOOKUPS:
        return f'Read as {parsed[first.tool].summary}.'
    if first.tool == 'demob':
        return SITE_TEXT
    words = [word for line in lines for word in line.split()]
    if words and all(is_mac(word) for word in words):
        return f"Read as {'a MAC address' if len(words) == 1 else 'MAC addresses'}: search text."
    if hosts:
        return f"Read as search text, or as {_plural(hosts, 'host name', 'host names')}."
    return SEARCH_TEXT


def read(text, site_pattern='', *, infoblox=True, search=True):
    """The ``Reading`` of ``text``. ``site_pattern`` is the session's ``[site] code_pattern`` ('' when none is set).
    ``infoblox`` False leaves out the tools that need Infoblox (the page would show its setup card, not its form) and
    says so; ``search`` False leaves out Configuration Search (unavailable on this system).
    Reads at most 64 KiB (``target_preview.MAX_BYTES``): a larger text gets no offer and the line says where it goes."""
    text = text or ''
    if not text.strip():
        return Reading()
    if too_long(text):
        return Reading(TOO_LONG)
    pattern = site_rule(site_pattern)
    parsed = {tool: parse(text, tool, expand=False) for tool in LOOKUPS}
    lookups = [offer for offer in (_lookup_offer(tool, parsed[tool]) for tool in LOOKUPS) if offer]
    preference = _order(parsed['ping'])
    lookups.sort(key=lambda offer: (-len(offer.lines), preference.index(offer.tool)))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    found, site = _search_offer(lines, pattern) if search else None, _site_offer(lines, pattern)
    if any(token.kind in ('address', 'network', 'range') for tool in ('subnet', 'ping') for token in parsed[tool].tokens):
        site = None  # an address in any spelling the tokenizer reads (a range, a URL's host, a /8) is no site code
    words = bool(found) and _bare_words(parsed['ping'])
    first = ([site] if site and pattern else []) + ([found] if found and words else [])
    last = ([found] if found and not words else []) + ([site] if site and not pattern else [])
    offers = first + lookups + last
    note = ''
    if not infoblox:
        kept = [offer for offer in offers if offer.tool not in NEEDS_INFOBLOX]
        note, offers = (NEEDS_SETUP if len(kept) != len(offers) else ''), kept
    if not offers:
        return Reading(NOTHING if not note else '', (), note)
    hosts = next((len(offer.lines) for offer in offers if offer.tool == 'ping'), 0) if words else 0
    return Reading(_summary(offers[0], parsed, lines, hosts), tuple(offers), note)
