"""
Row actions (R4-02) and Copy (R4-05): the one menu of a cell, and the handoff that its actions make.

A cell that holds an address, a subnet or a name has one button; it opens the page's one menu (as the Map has one popup)
with the actions that fit the value: Ping, Monitor, Look up in IP, Look up in Subnets, Search configurations, and Copy.
Every action but Copy prefills the target tool and opens it, and starts nothing (D5). A column heading has a button too,
with Copy column. The menu is the script ``JS``; a choice is sent to the table that owns the cell (``cnrowpick``).

The top of the module is pure (the standard library only: ``tables`` imports it for the cell's markup); the web stack is
imported inside the functions that draw.
"""
from __future__ import annotations

import ipaddress
import json
from html import escape

ACTIONS = ('ping', 'monitor', 'ip', 'subnet', 'config_search')   # the tools, in the order of the menu
COPY = 'copy'
COPY_COLUMN = 'copy-column'            # one value per line
COPY_COLUMN_LIST = 'copy-column-list'  # one line, separated by commas
COLUMN_ACTIONS = (COPY_COLUMN, COPY_COLUMN_LIST)
LABELS = {'ping': 'Ping', 'monitor': 'Monitor', 'ip': 'Look up in IP', 'subnet': 'Look up in Subnets',
          'config_search': 'Search configurations', COPY: 'Copy', COPY_COLUMN: 'Copy column, one per line',
          COPY_COLUMN_LIST: 'Copy column, comma separated'}
# What a tool takes: IP asks Infoblox about addresses; Subnets about an address or a subnet; the others take any of the three.
FITS = {'ping': ('address', 'network', 'name'), 'monitor': ('address', 'network', 'name'), 'ip': ('address',),
        'subnet': ('address', 'network'), 'config_search': ('address', 'network', 'name')}
NAME_FIELDS = {'name', 'names', 'host name', 'hostname', 'fqdn', 'ptr name', 'infoblox name'}  # besides the address columns
MAX_VALUE = 512   # a value sent back by the page is read as untrusted text
EVENT = 'cnrowpick'

CHANGED = 'The table changed while the menu was open. Open the menu again.'
_WORDS = {'none', 'null', 'true', 'false', 'unused', 'used', 'n/a', 'unknown'}   # a status in a name column is no host


def network_of(text):
    """The address or network ``text`` is, or None (a zone id, a name, a sentence)."""
    if not text or '%' in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _host_name(text):
    """A host name as the tokenizer reads one (``is_fqdn``), and one that looks like a host: a dot, a hyphen or a digit
    with a letter in it. A word such as UNUSED, None or 1234 in a name column is a value, not a host."""
    from cn_tool.utils.validation import is_fqdn
    if ':' in text or text.casefold() in _WORDS or not is_fqdn(text) or text.isdigit():
        return False
    return '.' in text or '-' in text or (any(c.isdigit() for c in text) and any(c.isalpha() for c in text))


def classify(text):
    """What a cell's text is as a target: 'address', 'network' (a subnet), 'name' (a host name), or '' (a blank, a
    list, a sentence, a status)."""
    text = (text or '').strip()
    if network_of(text) is not None:
        return 'network' if '/' in text else 'address'
    return 'name' if _host_name(text) else ''


def actions_for(text, own=''):
    """The menu of a cell: the tools that take its value (not the page's own, ``own``), then Copy (always). A value
    longer than ``MAX_VALUE`` is no target: it has Copy only."""
    kind = classify(text) if len(text or '') <= MAX_VALUE else ''
    return [tool for tool in ACTIONS if kind in FITS[tool] and tool != own] + [COPY]


def menu_button_html(text, own='', tab=False):
    """The button of a cell, as markup. Its name says whose actions they are; its glyph is drawn by CSS, so the cell's
    text (and an export of it) is unchanged. A value longer than ``MAX_VALUE`` is sent back cut (``data-cut``): the
    table reads the whole of it from its row. ``tab``: the one button of the table body that is in the tab order (the
    others are reached by the arrow keys, ``JS``)."""
    text = (text or '').strip()
    cut = len(text) > MAX_VALUE
    shown = text[:MAX_VALUE]
    named = shown if len(shown) <= 40 else shown[:37] + '…'
    return (f'<button type="button" class="cn-row-menu" data-row-menu tabindex="{0 if tab else -1}" aria-haspopup="menu" '
            f'aria-expanded="false" aria-label="Actions for {escape(named, quote=True)}" data-value="{escape(shown, quote=True)}"'
            f'{" data-cut" if cut else ""} data-actions="{" ".join(actions_for(text, own))}"></button>')


def column_button_html(key, heading, tab=False):
    """The button of a column heading (Copy column); ``tab`` as for ``menu_button_html``."""
    return (f'<button type="button" class="cn-col-menu" data-col-menu="{escape(key, quote=True)}" tabindex="{0 if tab else -1}" '
            f'aria-haspopup="menu" aria-expanded="false" aria-label="Column actions for {escape(heading, quote=True)}" '
            f'data-actions="{" ".join(COLUMN_ACTIONS)}"></button>')


def clean_value(value, cut=False):
    """A value the page sent back, or None: text, not blank, not longer than ``MAX_VALUE`` (a cut one is exactly that
    long: it is the start of a longer value that the table reads from its row)."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > MAX_VALUE:
        return None
    return value


def column_text(values, lines=True):
    """What Copy column puts on the clipboard: the non-blank values, one per line or comma separated."""
    return ('\n' if lines else ', ').join(values)


def copied_value(value):
    """The status line after Copy (K5): the value itself, shortened when it is long."""
    return f'Copied {value}.' if len(value) <= 60 else f'Copied {value[:57]}… ({len(value):,} characters).'


def copied_column(count, heading):
    noun = 'value' if count == 1 else 'values'
    return f'Copied {count:,} {noun} from {heading}.'


def nothing_to_copy(heading):
    return f'Nothing to copy: {heading} has no values in the rows shown by the filter.'


def column_refusal(count, limit=None):
    """'' when a column of ``count`` rows may be copied, else why not (it is not Copy table that takes up to this many)."""
    from .table_actions import MAX_COPY_ROWS
    limit = MAX_COPY_ROWS if limit is None else limit
    if count is None or count <= limit:
        return ''
    return (f'{count:,} rows are too many to copy a column from. Copy column takes up to {limit:,} rows: '
            f'filter the table to fewer rows.')


CSS = '''
.cn-row-menu, .cn-col-menu { border:0; background:transparent; color:var(--cn-link); font:inherit; cursor:pointer;
  min-width:24px; min-height:24px; padding:0 4px; margin-left:4px; border-radius:4px; vertical-align:middle; }
.cn-row-menu::before, .cn-col-menu::before { content:"\\22EF"; font-weight:700; }
.cn-col-menu::before { content:"\\25BE"; }
/* A menu button is a 24 px target for a small mark: it stands 4 px into the cell's own padding (its focus ring still
   fits), and a heading's follows its sort button at once, so a table of seven columns still fits a 1280 px window. */
.cn-row-menu, .cn-col-menu { margin-right:-4px; }
.cn-col-menu { margin-left:0; }
.cn-row-menu:hover, .cn-col-menu:hover, .cn-row-menu[aria-expanded=true], .cn-col-menu[aria-expanded=true] { background:var(--cn-action-hover); }
.cn-row-menu:focus-visible, .cn-col-menu:focus-visible, .cn-row-menu-list button:focus-visible { outline:2px solid var(--cn-focus); outline-offset:1px; }
.cn-has-menu > .cn-cell { display:inline-block; vertical-align:middle; }
.cn-row-menu-list { position:fixed; z-index:6000; display:flex; flex-direction:column; min-width:200px; max-width:min(92vw,320px);
  padding:4px; background:var(--cn-panel); color:var(--cn-ink); border:1px solid var(--cn-line); border-radius:6px; }
.cn-row-menu-list button { text-align:left; border:0; background:transparent; color:inherit; font:inherit; cursor:pointer;
  min-height:36px; padding:4px 10px; border-radius:4px; }
.cn-row-menu-list button:hover, .cn-row-menu-list button:focus { background:var(--cn-action-hover); }
@layer overrides { @media (forced-colors: active) { .cn-row-menu-list { border:1px solid CanvasText; }
  .cn-row-menu-list button:focus { forced-color-adjust:none; background:Highlight; color:HighlightText; } } }
'''

DISPOSE = 'window.cnRowMenu && window.cnRowMenu.close(false)'   # the page's leave (``PageScope.js``): no menu outlives its tool

JS = '''(() => {
  if (window.cnRowMenu) return;
  const LABELS = %(labels)s;
  // ``home`` is where the open menu came from: the table's box, the column, the row and the value. The row's button can be
  // replaced by a redraw of the rows while the menu is open (a filter, a new round, a batch of hosts): the menu goes on
  // from what it remembered, and the focus goes back to the button found again, else to the box.
  let menu = null, anchor = null, place = null, home = null;
  const ARROWS = ['ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight', 'Home', 'End'];
  const find = () => {
    if (!home || !home.region.isConnected) return null;
    if (home.row === null) return home.region.querySelector('[data-col-menu="' + CSS.escape(home.col) + '"]');
    // The same value in the same column: the row may have moved, or be a new one with the same cell; another row's is not it.
    return [...home.region.querySelectorAll('td[data-col="' + CSS.escape(home.col) + '"] [data-row-menu]')]
      .find((button) => (button.dataset.value ?? '') === home.value) || null;
  };
  const stop = (button) => {   // the one button of its group that is in the tab order
    const root = button.closest('tbody, thead');
    if (root) for (const other of root.querySelectorAll('.cn-row-menu, .cn-col-menu')) other.tabIndex = other === button ? 0 : -1;
  };
  const close = (focus) => {
    if (!menu) return;
    const old = anchor, where = home;
    menu.remove(); menu = anchor = place = null;
    const button = old && old.isConnected ? old : find();
    if (button) button.setAttribute('aria-expanded', 'false');
    if (old && old !== button) old.setAttribute('aria-expanded', 'false');
    home = where;
    if (focus) { const target = button || (where && where.region.isConnected ? where.region : null); if (target) { if (button) stop(button); target.focus(); } }
    home = null;
  };
  const items = () => menu ? [...menu.querySelectorAll('[role=menuitem]')] : [];
  const open = (button) => {
    close(false);
    anchor = button;
    const region = button.closest('.cn-table-scroll');
    const row = button.closest('tr[data-row]');
    home = {region, col: button.dataset.colMenu ?? button.closest('td')?.dataset.col ?? '', row: button.dataset.colMenu !== undefined || !row ? null : row.dataset.row,
            value: button.dataset.value ?? '', cut: button.hasAttribute('data-cut')};
    menu = document.createElement('div');
    menu.className = 'cn-row-menu-list';
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', button.getAttribute('aria-label') || 'Actions');
    for (const id of (button.dataset.actions || '').split(' ').filter(Boolean)) {
      const item = document.createElement('button');
      item.type = 'button'; item.tabIndex = -1; item.dataset.action = id;
      item.setAttribute('role', 'menuitem');
      item.textContent = LABELS[id] || id;
      menu.append(item);
    }
    // Focus leaving the menu (another control, another window) ends it.
    menu.addEventListener('focusout', (event) => {
      if (event.relatedTarget && menu && menu.contains(event.relatedTarget)) return;
      const mine = menu;
      setTimeout(() => { if (menu === mine && !mine.contains(document.activeElement)) close(false); }, 0);
    });
    (button.closest('main') || document.body).append(menu);  // inside the page's landmark
    const box = button.getBoundingClientRect();
    const room = window.innerHeight - box.bottom;
    menu.style.left = Math.max(4, Math.min(box.left, window.innerWidth - menu.offsetWidth - 4)) + 'px';
    menu.style.top = (room >= menu.offsetHeight + 4 || box.top < menu.offsetHeight ? box.bottom + 2 : box.top - menu.offsetHeight - 2) + 'px';
    place = [box.left, box.top];
    button.setAttribute('aria-expanded', 'true');
    items()[0]?.focus();
  };
  const pick = (item) => {
    const where = home;
    const detail = {action: item.dataset.action, col: where.col, row: where.row === null ? null : +where.row, value: where.value, cut: where.cut};
    close(true);
    if (where.region.isConnected) where.region.dispatchEvent(new CustomEvent('%(event)s', {detail}));
  };
  // Arrow keys in the tables' buttons: one tab stop for the body's buttons and one for the headings'.
  const move = (event, button) => {
    const heading = button.classList.contains('cn-col-menu');
    const root = button.closest(heading ? 'thead' : 'tbody');
    const all = root ? [...root.querySelectorAll(heading ? '.cn-col-menu' : '.cn-row-menu')] : [];
    const at = all.indexOf(button);
    let next = null;
    if (event.key === 'Home') next = all[0];
    else if (event.key === 'End') next = all[all.length - 1];
    else if (event.key === 'ArrowRight') next = all[at + 1];
    else if (event.key === 'ArrowLeft') next = all[at - 1];
    else if (!heading) {
      const col = button.closest('td').dataset.col, same = all.filter((other) => other.closest('td').dataset.col === col);
      next = same[same.indexOf(button) + (event.key === 'ArrowDown' ? 1 : -1)];
    }
    event.preventDefault();
    if (next) { stop(next); next.focus(); }
  };
  document.addEventListener('click', (event) => {
    const target = event.target.nodeType === 1 ? event.target : event.target.parentElement;
    const item = target && target.closest('.cn-row-menu-list [data-action]');
    if (item) { pick(item); return; }
    const button = target && target.closest('[data-row-menu], [data-col-menu]');
    if (button) { stop(button); if (button === anchor) close(true); else open(button); return; }
    close(false);
  }, true);
  document.addEventListener('keydown', (event) => {
    if (!menu) {
      const button = event.target.closest && event.target.closest('.cn-row-menu, .cn-col-menu');
      if (button && ARROWS.includes(event.key) && !event.altKey && !event.ctrlKey && !event.metaKey) move(event, button);
      return;
    }
    const list = items(), at = list.indexOf(document.activeElement);
    if (event.key === 'Escape') { close(true); event.preventDefault(); event.stopPropagation(); }
    else if (event.key === 'Tab') close(true);
    else if (event.key === 'ArrowDown') { list[(at + 1) %% list.length]?.focus(); event.preventDefault(); }
    else if (event.key === 'ArrowUp') { list[(at - 1 + list.length) %% list.length]?.focus(); event.preventDefault(); }
    else if (event.key === 'Home') { list[0]?.focus(); event.preventDefault(); }
    else if (event.key === 'End') { list[list.length - 1]?.focus(); event.preventDefault(); }
  }, true);
  // A scroll that leaves the button where it is (the browser bringing it into view while it is clicked) keeps the menu.
  window.addEventListener('scroll', (event) => {
    if (!menu || menu.contains(event.target)) return;
    const now = anchor.isConnected ? anchor.getBoundingClientRect() : null;
    if (!now || Math.abs(now.left - place[0]) > 1 || Math.abs(now.top - place[1]) > 1) close(false);
  }, {passive: true, capture: true});
  window.addEventListener('resize', () => close(false), {passive: true});
  window.cnRowMenu = {close, isOpen: () => !!menu};
})();''' % dict(labels=json.dumps(LABELS), event=EVENT)

PICK_HANDLER = '(event) => emit(event.detail)'


def apply_assets():
    """The menu's stylesheet and script, once per page (``scope.add_once``)."""
    from nicegui import ui

    from .scope import add_once

    from .scope import current

    client = ui.context.client
    add_once(client, 'row-actions', css=CSS, script=JS)
    page = current(client)
    if page is not None:
        page.js('', DISPOSE)


async def hand_over_value(client, tool, value, source, *, fallback, alive, say):
    """Prefill ``tool`` with one value and open it (D5: nothing runs). ``say(text)`` is the table's status line, for a
    refusal; ``alive()`` is false once the table's page was left; ``fallback`` gets the focus after a question."""
    from .send_targets import hand_over

    async def refuse(text):
        say(text)
    await hand_over(client, tool, [value], source, fallback=fallback, refuse=refuse, alive=alive,
                    title=f"{LABELS[tool]} {value if len(value) <= 40 else value[:37] + '…'}?")
