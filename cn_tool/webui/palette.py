"""The command palette (R4-03, tracker S6): Ctrl+K (Cmd+K on a Mac) opens one box and a list of what can be done here.

``Palette(shell)`` draws the dialog once per tab (``shell.render_shell``) and answers two events of the browser:

- ``cn_palette_open`` (Ctrl+K, from ``keys.py``'s key script): the dialog opens and the whole list is sent **once**
  (``cnPalette.fill``). The commands are ``keys.py``'s (``Command`` and its builders); the server fills in what the page
  holds: its Run buttons (``PageShell.waits``), its Stop, its tables' export buttons, its recent and pinned sets
  (``PageShell.sets``; the pinned ones are read off the event loop), the other tools, Report and Help.
- ``cn_palette_choose {id, token}``: one event for a choice. The dialog closes; what the browser does itself (a click
  on the command's control, a switch to a tool) it does when the dialog has gone, and what the server does (Stop, a
  set) waits for that same moment (``cnPalette.hidden()``), so a command starts from where the user was.

The browser does the rest without the server: which commands the page shows now (a command's control must show; one
that is off is listed with its reason), the filter, the arrow keys and the ARIA attributes. It is the WAI-ARIA
combobox with a listbox popup: the focus stays in the box (``role=combobox``, ``aria-controls``, ``aria-expanded``,
``aria-activedescendant``), the options are ``role=option`` with ``aria-selected``, and nothing is a live region: the
page keeps its one polite voice, and a query that matches nothing is one disabled option, which is the active one.

Every command is a control the page or the header already shows, so nothing is reachable only from here. Not offered,
on purpose: Quit, Stop for another tool's job (the header's Stop… is beside its pill), Clear results, Delete report.
Design: ``docs/plans/webui-r4-03-command-palette.md``. NiceGUI is imported inside the functions.
"""
from __future__ import annotations

import asyncio
import json

from . import keys

TITLE = 'Command palette'
LABEL = 'Command'
LIST_LABEL = 'Commands'
KEY_HELP = 'Up and Down choose, Enter does it, Escape closes.'
OPEN = 'cn_palette_open'
CHOOSE = 'cn_palette_choose'
HIDDEN_TIMEOUT = 3  # seconds the server waits for the dialog to go before a command of its own is given up

CSS = '''
.cn-palette { width:min(560px, 100%); max-width:100%; gap:8px; padding:16px; }
.cn-palette-head { display:flex; align-items:center; justify-content:space-between; gap:8px; width:100%; }
.cn-palette-head h2 { margin:0; }
.cn-palette-label { font-weight:600; }
.cn-palette-input { width:100%; box-sizing:border-box; font:inherit; color:var(--cn-ink); background:var(--cn-panel);
  border:1px solid var(--cn-field-line); border-radius:4px; padding:8px 10px; }
.cn-palette-input:focus-visible { outline:3px solid var(--cn-focus); outline-offset:1px; }
.cn-palette-list { list-style:none; margin:0; padding:2px; width:100%; max-height:min(50vh, 420px); overflow-y:auto; }
.cn-palette-list:empty { display:none; }
.cn-palette-list li { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:2px 12px;
  min-height:32px; padding:4px 8px; border:2px solid transparent; border-radius:4px; cursor:pointer; overflow-wrap:anywhere; }
.cn-palette-list li[aria-selected=true] { background:var(--cn-action-hover); border-color:var(--cn-focus); }
.cn-palette-list li[aria-disabled=true] { cursor:default; }
.cn-palette-list li[aria-disabled=true], .cn-palette-hint, .cn-palette-reason { color:var(--cn-muted); }
.cn-palette-name { min-width:0; }
.cn-palette-hint { font-size:var(--cn-text-small); white-space:nowrap; }
.cn-palette-reason { flex:0 0 100%; font-size:var(--cn-text-small); }
@layer overrides { @media (forced-colors: active) {
  .cn-palette-list li[aria-selected=true] { forced-color-adjust:none; background:Highlight; color:HighlightText; border-color:Highlight; }
  .cn-palette-list li[aria-selected=true] > * { color:HighlightText; }
  .cn-palette-list li[aria-disabled=true] { color:GrayText; }
} }
'''

# One script per document (``window.cnPalette``); it installs no document or window listener: the key script hands it
# every keydown and keyup in the capture phase (``key``, ``keyup``), and the box, the list and the dialog call it
# from their own events.
#   key(event)      Ctrl+K (Cmd+K on a Mac; never with Shift or Alt, so never AltGr) opens, and closes an open palette.
#                   While the dialog is on its way (one round trip), what is typed is kept for its box and from the
#                   page: the event stops here, and so does its keyup (``keyup``).
#   fill(list, n)   the list of this opening, once: a command with a control is kept only while that control shows.
#   left()          the dialog has gone: the focus goes back to where it was, and then the chosen command is done.
#   hidden()        a promise of that moment, for a command the server does.
SCRIPT = '''<script>
(() => {
  if (window.cnPalette) return;
  const NONE = %(none)s, WAIT = 1500;
  const mac = /Mac|iPhone|iPad/.test(navigator.platform || '');
  const S = {raw: null, commands: null, rows: [], active: -1, opener: null, opening: 0, typed: '', after: null, token: 0,
             chosen: false, live: false, waiters: [], held: new Map()};
  const input = () => document.querySelector('[data-cn-palette-input]');
  const list = () => document.querySelector('[data-cn-palette-list]');
  const visible = (el) => el.getClientRects().length > 0;
  const find = (selector) => {
    try { return [...document.querySelectorAll(selector)].find(visible) || null; } catch (error) { return null; }
  };
  const off = (el) => el.disabled || el.getAttribute('aria-disabled') === 'true';
  const matches = (query, text) => {
    const hay = text.toLowerCase();
    return query.toLowerCase().split(/\\s+/).filter(Boolean).every((word) => hay.includes(word));
  };
  const pending = () => S.opening > 0 && Date.now() < S.opening;
  const composing = (event) => event.isComposing || event.keyCode === 229;  // Safari says a composing key only by 229
  // A command that stands for a control of the page: listed while the control shows (or the one that brings it back),
  // off while the control is off.
  const ready = (command) => {
    if (!command.sel) return command;
    const control = find(command.sel);
    if (control) return Object.assign({}, command, {off: off(control)});
    return command.alt && find(command.alt) ? Object.assign({}, command, {off: false}) : null;
  };
  const activate = (index) => {
    const box = input(), ul = list();
    if (!box || !ul) return;
    const before = ul.children[S.active], now = ul.children[index];
    if (before) before.setAttribute('aria-selected', 'false');
    S.active = now ? index : -1;
    if (!now) { box.removeAttribute('aria-activedescendant'); return; }
    now.setAttribute('aria-selected', 'true');
    box.setAttribute('aria-activedescendant', now.id);
    now.scrollIntoView({block: 'nearest'});
  };
  const render = () => {
    const box = input(), ul = list();
    if (!box || !ul) return;
    // Read against the page each time: a control that came on (or went) while the palette is open is as it is now.
    S.commands = S.raw && S.raw.map(ready).filter(Boolean);
    const shown = (S.commands || []).filter((command) => matches(box.value, command.label));
    S.rows = shown.length || !S.commands ? shown : [{label: NONE, off: true, none: true}];
    S.active = -1;
    ul.textContent = '';
    S.rows.forEach((command, index) => {
      const item = document.createElement('li');
      item.id = 'cn-palette-option-' + index;
      item.dataset.index = index;
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', 'false');
      const part = (name, text) => {
        const span = document.createElement('span');
        span.className = name;
        span.textContent = text;
        item.append(span);
      };
      part('cn-palette-name', command.label);
      if (command.off) {
        item.setAttribute('aria-disabled', 'true');
        if (!command.none) part('cn-palette-reason', command.reason || '');
      } else if (command.hint) part('cn-palette-hint', command.hint);
      ul.append(item);
    });
    box.setAttribute('aria-expanded', S.rows.length ? 'true' : 'false');
    // Enter does the top hit: the first command that can be done is the active one.
    activate(S.rows.length ? Math.max(S.rows.findIndex((command) => !command.off), 0) : -1);
  };
  // The dialog is there: what was typed on the way goes into its box.
  const settle = () => {
    const box = input();
    if (!box) return;
    S.live = true;
    if (S.opening) {
      S.opening = 0;
      if (S.typed) { box.value = S.typed; S.typed = ''; }
    }
  };
  const fill = (commands, token) => {
    S.token = token;
    S.raw = commands;
    settle();
    render();
  };
  const focused = () => { if (S.opening) { settle(); render(); } };
  const choose = (index) => {
    const command = S.rows[index];
    if (!command || command.off || S.chosen) return;
    S.chosen = true;
    S.after = () => {
      if (command.go) { window.cnShell.go(command.go); return; }
      const control = find(command.sel);
      if (command.server) {  // the server does it; a form that is folded is opened for it first (Edit)
        const back = !control && command.alt ? find(command.alt) : null;
        if (back) back.click();
      } else if (control && !off(control)) control.click();
    };
    window.emitEvent(%(choose)s, {id: command.id, token: S.token});
  };
  const keydown = (event) => {
    const count = S.rows.length;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (count) activate((Math.max(S.active, 0) + (event.key === 'ArrowDown' ? (S.active < 0 ? 0 : 1) : count - 1)) %% count);
    } else if (event.key === 'Enter' && !composing(event)) {
      event.preventDefault();
      // The server closes the dialog, often before the key is let go (a press lasts about 0.1 s), and the focus is
      // back on the element that had it: the keyup is the palette's too, or it would act there (it opened the Report
      // menu, whose button toggles on Enter's keyup, over the Help that was chosen).
      S.held.set('Enter', Date.now() + 3000);
      choose(S.active);
    }
  };
  const pick = (event) => {
    const item = event.target.closest && event.target.closest('li[role=option]');
    if (item) choose(Number(item.dataset.index));
  };
  const cancel = () => { S.after = null; if (!input()) { S.opening = 0; S.typed = ''; } };
  const left = () => {
    const opener = S.opener, after = S.after;
    Object.assign(S, {raw: null, commands: null, rows: [], active: -1, opener: null, opening: 0, typed: '', after: null,
                      chosen: false, live: false});
    const active = document.activeElement;
    if ((!active || active === document.body) && opener && opener !== document.body && opener.isConnected && !opener.disabled)
      opener.focus({preventScroll: true});
    if (after) after();
    for (const done of S.waiters.splice(0)) done(true);
  };
  const hidden = () => (S.live || pending() ? new Promise((done) => S.waiters.push(done)) : Promise.resolve(true));
  const toggle = () => {
    if (input()) { const close = document.querySelector('[data-cn-palette-close]'); if (close) close.click(); return; }
    if (pending() || document.body.dataset.cnClosed || !window.emitEvent || !(window.socket && window.socket.connected)
        || document.querySelector('.q-dialog, .q-menu, .cn-row-menu-list')) return;
    Object.assign(S, {raw: null, commands: null, rows: [], active: -1, typed: '', after: null, chosen: false,
                      opening: Date.now() + WAIT, opener: document.activeElement});
    window.emitEvent(%(open)s);
  };
  const chord = (event) => !event.altKey && !event.shiftKey
    && (mac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey)
    && (event.key.toLowerCase() === 'k' || (!/^[a-z]$/i.test(event.key) && event.code === 'KeyK'));
  const key = (event) => {
    if (chord(event)) {
      event.preventDefault();  // always: the key never means the browser's search here and the palette there
      if (!event.repeat) toggle();
      return true;
    }
    if (!pending() || composing(event) || event.ctrlKey || event.metaKey || event.altKey) return false;
    if (event.key.length === 1) S.typed += event.key;
    else if (event.key === 'Backspace') S.typed = S.typed.slice(0, -1);
    else if (event.key !== 'Enter') return false;  // an Enter meant for the palette starts nothing on the page
    // Kept from the page altogether (the key script calls this in the capture phase): the focused element never sees
    // it, and neither its keyup, on which a button would click.
    event.preventDefault();
    event.stopPropagation();
    // Enter and Space press a control when they are let go: their keyup is the palette's too (for a few seconds: a
    // keyup that never came, the window having lost the focus, must not take a later one).
    if (event.key === 'Enter' || event.key === ' ') S.held.set(event.key, Date.now() + 3000);
    return true;
  };
  const keyup = (event) => {
    const until = S.held.get(event.key);
    S.held.delete(event.key);
    if (!until || Date.now() > until) return false;
    event.preventDefault();
    event.stopPropagation();
    return true;
  };
  window.cnPalette = {key, keyup, fill, focused, typed: render, keydown, pick, cancel, left, hidden, matches,
                      open: () => !!input()};
})();
</script>'''


def script():
    return SCRIPT % dict(none=json.dumps(keys.NO_MATCH), open=json.dumps(OPEN), choose=json.dumps(CHOOSE))


def _selector(element):
    return '#' + element.html_id


class Palette:
    """The tab's palette: the dialog, the list of an opening and what a choice does. One per ``PageShell``."""

    def __init__(self, shell):
        from nicegui import ui
        from .dialogs import trap_focus
        from .scope import add_once

        self.shell = shell
        self._client = client = ui.context.client
        self._token = 0  # the opening the browser's list belongs to: a choice names it
        self._turn = None  # the page that list was built for (``PageShell.page_turn``): a choice is for that page only
        self._commands = {}  # id -> keys.Command, of that opening
        self._actions = {}  # id -> what the server does for a ``server`` command (a coroutine function)
        add_once(client, 'palette', css=CSS, script=script())
        # no-refocus: the script gives the focus back itself (``left``), to the very element that had it; Quasar's own
        # refocus goes to the nearest ancestor with a tabindex after Escape (a table's region, not its filter box).
        with ui.dialog().props('no-refocus position=top transition-duration=0') as self.dialog, ui.card().classes('cn-palette') as card:
            with ui.element('div').classes('cn-palette-head'):
                with ui.element('h2').classes('text-h6') as title:
                    ui.label(TITLE)
                ui.button('Close', on_click=self.dialog.close).props('flat dense no-caps data-cn-palette-close')
            label = ui.element('label').classes('cn-palette-label')
            label._text = LABEL
            box = ui.element('input').classes('cn-palette-input').props(
                'type=text role=combobox aria-autocomplete=list aria-expanded=false autocomplete=off autocapitalize=off '
                'spellcheck=false autofocus data-cn-palette-input')
            options = ui.element('ul').classes('cn-palette-list').props('role=listbox data-cn-palette-list')
            options._props['aria-label'] = LIST_LABEL
            help_line = ui.label(KEY_HELP).classes('cn-muted text-caption')
        label._props['for'] = box.html_id
        box._props['aria-controls'] = options.html_id
        box._props['aria-describedby'] = help_line.html_id
        self.dialog.props(f'aria-labelledby={title.html_id}')
        box.on('focus', js_handler='() => window.cnPalette?.focused()')
        box.on('input', js_handler='() => window.cnPalette?.typed()')
        box.on('keydown', js_handler='(event) => window.cnPalette?.keydown(event)')
        options.on('click', js_handler='(event) => window.cnPalette?.pick(event)')
        options.on('mousedown', js_handler='(event) => event.preventDefault()')  # a click leaves the focus in the box
        trap_focus(self.dialog, card)  # Tab and Shift+Tab wrap between the box and Close
        self.dialog.on('hide', self._left, js_handler='() => { window.cnPalette?.left(); emit(); }')
        ui.on(OPEN, self._open)
        ui.on(CHOOSE, self._choose)

    # -- the list ------------------------------------------------------------------------------------------------------

    def _exports(self):
        """The tables' Download and Copy buttons the tab holds, in the page's order: ``[(kind, label, selector)]``. The
        browser keeps the ones that show."""
        found = []
        for element in list(self._client.elements.values()):
            marker, label = element._props.get('data-table-export'), element._props.get('data-table-label')
            kind = str(marker or '').rpartition('-')[2]
            if label and kind in ('download', 'copy') and not element.is_deleted:
                found.append((kind, str(label), _selector(element)))
        return found

    async def _collect(self):
        """``(commands, actions)`` for the page as it is now. The pinned sets are a file: read off the event loop."""
        from . import target_sets, texts
        from .job_slots import own_view
        from .shell import PAGES, _owns

        shell = self.shell
        active, state, sets = shell.active, shell._state, shell.sets
        pinned, recent = await sets.entries() if sets is not None else ([], [])
        runs = [(run.text, _selector(run)) for run in shell._waiting if not run.is_deleted]
        view = own_view(state, active) if state is not None else None
        busy = keys.run_reason(getattr(shell._notice, 'text', ''), own=view is not None and _owns(view, active))
        stop, actions = None, {}
        if shell._stop is not None and not shell._stop.is_deleted and active in texts.STOP_LABELS:
            asks = active == 'monitor'  # B2: a Monitor is asked about first, as from the header
            stop = (texts.STOP_LABELS[active] + ('…' if asks else ''), _selector(shell._stop))
            actions['stop'] = self._stop_monitor if asks else self._stop_own
        commands = keys.page_commands(runs, stop=stop, busy=busy) + keys.tool_commands(PAGES, active)
        commands += keys.export_commands(self._exports())
        if sets is not None:
            chosen = keys.set_commands([target_sets.pinned_label(item) for item in pinned],
                                       [target_sets.recent_label(entry) for entry in recent], _selector(sets.toggle))
            for command, item in zip(chosen, [*pinned, *recent]):
                actions[command.id] = lambda text=item['text'], sets=sets: self._use_set(sets, text)
            commands += chosen
        return commands + keys.shell_commands(), actions

    def reset(self):
        """The tab's page is another one now (``PageShell.set_active``: another tool, or this one built again): the
        palette closes and its list is no list any more, so nothing of the page that was left can be chosen."""
        self._token += 1
        self._commands, self._actions, self._turn = {}, {}, None
        if self.dialog.value:
            self.dialog.close()

    def _left(self, _event=None):
        """The dialog has gone (Escape, Close, a choice): its list is spent. A choice took its command before this."""
        if not self.dialog.value:  # not the hide of an opening that a newer one has already replaced
            self._commands, self._actions = {}, {}

    async def _open(self, _event=None):
        client, shell = self._client, self.shell
        if client.is_deleted or self.dialog.value:
            return
        self._token = token = self._token + 1
        self._commands, self._actions = {}, {}
        turn = shell.page_turn
        self.dialog.open()
        try:
            commands, actions = await self._collect()
        except Exception:  # the list cannot be built (a page's sets, an element that went): no empty dialog is left open
            if not client.is_deleted and token == self._token:
                client.run_javascript('window.cnPalette?.cancel()')
                self.dialog.close()
            raise
        if client.is_deleted or token != self._token or not self.dialog.value:
            return  # the tab went, or the palette was closed (or opened again, or the page changed) while the sets were read
        if shell.page_turn != turn:  # another page was built meanwhile: the list is not this page's
            self.dialog.close()
            return
        self._turn = turn
        self._commands, self._actions = {command.id: command for command in commands}, actions
        client.run_javascript(f'window.cnPalette?.fill({json.dumps([command.wire() for command in commands])}, {token})')

    # -- a choice ------------------------------------------------------------------------------------------------------

    async def _choose(self, event):
        client, shell = self._client, self.shell
        args = event.args[0] if isinstance(event.args, list) and event.args else event.args
        args = args if isinstance(args, dict) else {}
        chosen, token = args.get('id'), args.get('token')
        # Only a command of the list sent for this opening, and only while the tab still shows the page it was built for.
        valid = (isinstance(chosen, str) and type(token) is int and token == self._token
                 and self._turn is not None and self._turn == shell.page_turn)
        command = self._commands.get(chosen) if valid else None
        action = self._actions.get(command.id) if command is not None else None
        self._commands, self._actions = {}, {}
        if client.is_deleted:
            return
        if command is None:  # not of the list this opening was sent: nothing is done, in the browser either
            client.run_javascript('window.cnPalette?.cancel()')
        self.dialog.close()
        if action is None:
            return  # the browser's own: a click on the command's control, or a tool, once the dialog has gone
        turn = shell.page_turn
        try:
            await client.run_javascript('window.cnPalette.hidden()', timeout=HIDDEN_TIMEOUT)
        except (TimeoutError, asyncio.TimeoutError):
            return
        if client.is_deleted or shell.page_turn != turn:
            return
        await action()

    async def _stop_own(self):
        self.shell.stop_own()

    async def _stop_monitor(self):
        await self.shell._indicator.request_stop('monitor')

    async def _use_set(self, sets, text):
        if self.shell.sets is sets:  # still the page that offered it
            await sets.use(text)
