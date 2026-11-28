"""
The Start box (R4-04, tracker S7): one box on the Subnets page that offers the tools which fit what was typed.

Optional and off by default: ``[webui] omnibox = true`` (Settings, "Web interface") turns it on, and the worker's
``ready`` event carries the choice (``SessionSnapshot.omnibox``). While it is off nothing is drawn: ``place()`` leaves
an empty, hidden holder that takes no part in the layout, so the page is as it was.

While it is on, the box reads its text 300 ms after the last change (``start_offers.read`` in a thread, at most
64 KiB) and draws a group of buttons, best fit first. A button, or Ctrl+Enter in the box for the first one, opens the
tool with the text it takes filled in, by the handoff that "Ping these" uses (``send_targets.handoff_script``; the tool
says where its targets came from and puts the focus on its own Run button). Nothing is started here (owner decision
D5). The box never takes the focus by itself, and the navigation stays as it is.

The line under the box is part of its description (``aria-describedby``), not a live region: the page keeps its one
polite region. A refused handoff is an alert, as on the tables. Design: ``docs/plans/webui-r4-04-omnibox.md``.
"""
import asyncio
import json

from . import lookup_inputs, start_offers, target_cap
from .send_targets import CANCEL, CONTINUE, OPENS, handoff_script, read_draft_script, too_many_line
from .target_compact import handoff_text
from .target_preview import DEBOUNCE

TITLE = 'Start'
LABEL = 'Addresses, subnets, host names, a site code or search text'
HELP = ('Type or paste anything. The tools that fit appear below; choosing one opens it with this text filled in, and '
        'nothing runs until you select that tool\'s own button. Ctrl+Enter (Cmd+Enter on a Mac) chooses the first.')
GROUP = 'Tools that fit'
# tab_state: the one prefill of the tab, ``dict(tool, text, entry)``: what Site Demobilization takes when it is the
# next tool built (it keeps no draft in the tab and no table hands anything to it). Any tool that is built ends it
# (``expire``, called by the router), used or not.
PREFILL = 'start_prefill'
# tab_state: the box handed search terms to Configuration Search by the tab's storage (the handoff of the row menu,
# ``send_targets.handoff_script``). They too are for the tool that is built next: ``expire`` takes them out of the
# storage when another tool is built instead.
SEARCH_SENT = 'start_search_sent'
SEARCH = 'config_search'
FIRST_KEY = 'Ctrl+Enter'  # the words beside the first offer: the cue that does not depend on how a button is filled
TEXT = 'start_text'  # tab_state: what the box held, found again after a visit to another tool

CSS = '''
.cn-start { display:flex; flex-direction:column; gap:8px; min-width:0; }
.cn-start h2 { margin:0; }
.cn-start textarea { max-height:calc(10 * 1.5em + 16px); }  /* a pasted list scrolls in the box; the handle is box_resize's */
.cn-start-summary { min-height:1.5em; color:var(--cn-muted); overflow-wrap:anywhere; }
.cn-start-offers { display:flex; flex-wrap:wrap; align-items:center; gap:8px 12px; min-width:0; }
.cn-start-offers:empty { display:none; }
.cn-start-offer { display:flex; flex-wrap:wrap; align-items:center; gap:4px 8px; min-width:0; max-width:100%; }
.cn-start-offer .q-btn { max-width:100%; min-width:0; }
.cn-start-offer .q-btn .block { overflow-wrap:anywhere; white-space:normal; text-align:left; }
.cn-start-refusal:empty, .cn-start-note:empty { display:none; }
.cn-start-key { border:1px solid var(--cn-line); border-radius:4px; padding:0 6px; color:var(--cn-muted); font-size:var(--cn-text-small); white-space:nowrap; }
@media (forced-colors: active) { .cn-start-offer .q-btn[data-start-first] { border-width:3px; border-style:double; } }
@media(max-width:600px) {
  .cn-start-offer { flex:1 1 100%; }
  .cn-start-offer .q-btn { width:100%; }
}
'''


def place():
    """The place of the Start box on the page: an empty holder that is not displayed, so it takes no part in the
    layout until ``attach(...).follow`` finds the setting on."""
    from nicegui import ui
    holder = ui.element('div').classes('w-full').props('data-start-holder')
    holder.set_visibility(False)
    return holder


def open_script(tool):
    """Open ``tool`` inside the root, or by a load when there is no router."""
    route = json.dumps(start_offers.ROUTES[tool])
    return f'window.cnShell ? window.cnShell.go({route}) : window.location.assign({route});'


class StartBox:
    """The Start box in ``holder``. ``here`` is the tool whose page it is on and ``fill(text, store)`` what that page
    does with a handoff to itself (nothing is opened: the page writes its own box and says so); ``draft()`` answers
    that page's unsent Targets text."""

    def __init__(self, controller, scope, holder, *, here, fill, draft):
        self.controller, self.scope, self.holder = controller, scope, holder
        self.here, self.fill, self.draft = here, fill, draft
        self.on, self.pattern, self.infoblox = False, '', True
        self.version, self.shown = 0, None
        self.box = self.summary = self.offers = self.note = self.refusal = None

    def follow(self, state):
        """Take the session's snapshot: draw the box when the setting is on, take it away when it is off."""
        on, pattern = bool(getattr(state, 'omnibox', False)), getattr(state, 'site_code_pattern', '') or ''
        # Infoblox is not set up: Subnets, IP and Site Demobilization show their setup card, not a form to fill.
        infoblox = getattr(state, 'infoblox_configured', None) is not False
        if on and not self.on:
            self.on, self.pattern, self.infoblox = True, pattern, infoblox
            self._build()
        elif not on and self.on:
            self.on = False
            self.holder.clear()
            self.holder.set_visibility(False)
            self.box = None
        elif on and (pattern, infoblox) != (self.pattern, self.infoblox):
            self.pattern, self.infoblox = pattern, infoblox
            self._changed()

    def _read(self, text):
        from cn_tool.utils import oscompat
        # Configuration Search says it is unavailable on macOS (config_page): it is not offered there.
        return start_offers.read(text, self.pattern, infoblox=self.infoblox, search=not oscompat.is_macos())

    def _build(self):
        from nicegui import ui
        from .results_first import form_field
        from .scope import add_once, tab_state

        client = self.holder.client
        add_once(client, 'start-box', css=CSS)
        add_once(client, 'target-cap', script=target_cap.SCRIPT)
        kept = tab_state(client)
        with self.holder:
            with ui.element('section').classes('cn-panel cn-start').props('data-start') as panel:
                with ui.element('h2').classes('text-h6') as title:
                    ui.label(TITLE)
                panel.props(f'aria-labelledby={title.html_id}')
                _, self.box = form_field('textarea', LABEL, value=kept.get(TEXT, ''), props='rows=1 autogrow data-start-box')
                lookup_inputs.helper_text(self.box, HELP)
                # Text only, its space reserved; not a live region: it is part of the box's description.
                self.summary = ui.label('').classes('cn-start-summary').props('data-start-summary')
                self.offers = ui.element('div').classes('cn-start-offers').props(f'role=group aria-label="{GROUP}" data-start-offers')
                # Why tools that would fit are not offered (Infoblox is not set up): text, no live region.
                self.note = ui.label('').classes('cn-muted text-sm cn-start-note').props('data-start-note')
                # What a refused edit says (target_cap): shown and hidden by the browser's guard, an alert when it appears.
                cap = ui.label(target_cap.MESSAGE).classes('cn-target-cap').props('role=alert data-target-cap').style('display:none')
                self.refusal = ui.label('').props('role=alert data-start-refusal').classes('text-sm cn-start-refusal')
        described = f"{self.box._props.get('aria-describedby', '')} {self.summary.html_id}".strip()
        self.box._props['aria-describedby'] = described
        self.box.on_value_change(self._changed)
        for modifier in ('ctrl', 'meta'):
            self.box.on(f'keydown.{modifier}.enter.prevent', lambda _: self.choose(None))
        self.holder.set_visibility(True)
        self.shown = None
        box_id, cap_id = json.dumps(self.box.html_id), json.dumps(cap.html_id)
        self.scope.when_connected(lambda: client.run_javascript(
            f'(() => {{ const root = document.getElementById({box_id}); '
            f"const input = root?.matches('textarea') ? root : root?.querySelector('textarea'); "
            f'if (input) window.cnTargetsCap?.guard(input, {cap_id}, null); }})()'))
        self._changed()

    def _alive(self):
        return self.scope.alive and self.on and self.box is not None and not self.box.is_deleted

    def _changed(self, _=None):
        from .scope import tab_state
        if not self._alive():
            return
        text = self.box.value or ''
        tab_state(self.box.client)[TEXT] = text
        self.version += 1
        if self.refusal.text:
            self.refusal.set_text('')  # a refusal is about the text it was made on
        if not text.strip():
            self._draw(start_offers.Reading())
            return
        self.scope.task(self._later(text, self.version), name='start-box')

    async def _later(self, text, version):
        # A change makes a newer version; an older read stops before it starts and never overwrites a newer one.
        await asyncio.sleep(DEBOUNCE)
        if version != self.version:
            return
        reading = await asyncio.to_thread(self._read, text)
        if version == self.version:
            self._draw(reading)

    def _draw(self, reading):
        from nicegui import ui
        if not self._alive() or self.shown == reading:
            return  # nothing is redrawn for a text that reads the same: a button keeps the focus it has
        self.shown = reading
        self.summary.set_text(reading.summary)
        self.note.set_text(reading.note)
        self.offers.clear()
        with self.offers:
            for index, offer in enumerate(reading.offers):
                with ui.element('div').classes('cn-start-offer'):
                    button = ui.button(offer.label, on_click=lambda _, tool=offer.tool: self.choose(tool))
                    # The first is the one Ctrl+Enter chooses: drawn filled, the others outlined.
                    button.props('no-caps' if index == 0 else 'outline no-caps')
                    button._props['data-start-offer'] = offer.tool
                    described = []
                    if index == 0:
                        button._props['data-start-first'] = 'true'
                        key = ui.label(FIRST_KEY).classes('cn-start-key').props('data-start-key')
                        key.tag = 'kbd'
                        described.append(key.html_id)
                    if offer.note:
                        described.append(ui.label(offer.note).classes('cn-muted text-sm').html_id)
                    if described:
                        button._props['aria-describedby'] = ' '.join(described)

    async def _refuse(self, text):
        """Say why nothing was handed over, as an alert: emptied first, so that a repeat is announced again."""
        self.refusal.set_text('')
        await asyncio.sleep(0.05)
        if self._alive():
            self.refusal.set_text(text)

    async def choose(self, tool):
        """Open ``tool`` (None: the first offer) with what it takes of the box, read now. Nothing runs."""
        from .scope import tab_state
        if not self._alive():
            return
        client = self.box.client
        reading = await asyncio.to_thread(self._read, self.box.value or '')
        if not self._alive():
            return
        offer = next((offer for offer in reading.offers if tool in (None, offer.tool)), None)
        if offer is None:
            return  # the text changed under the button: the next reading draws what fits it
        if offer.tool == SEARCH:
            # The handoff a row menu makes ("Search configurations"): the terms and the entry in the tab's storage, read
            # once by the page's one reader (``config_page``). The lines go as typed: a term is never rewritten.
            text = '\n'.join(offer.lines)
            if target_cap.too_long(text):  # never cut; the reading is of 64 KiB at most, so this is the guard, not a case
                await self._refuse(too_many_line(len(offer.lines)))
                return
            tab_state(client).pop(PREFILL, None)  # the tab has one prefill: this choice is the later one
            tab_state(client)[SEARCH_SENT] = True
            client.run_javascript(handoff_script(SEARCH, list(offer.lines), start_offers.SOURCE, text, entry=offer.entry()))
            return
        if offer.tool not in start_offers.LOOKUPS:
            # Site Demobilization keeps no draft in the tab and no table hands to it: its page takes this when it is built.
            tab_state(client)[PREFILL] = dict(tool=offer.tool, text='\n'.join(offer.lines), entry=offer.entry())
            client.run_javascript(open_script(offer.tool))
            return
        targets = list(offer.lines)
        # A list a box cannot send is written as ranges when they read the same, else refused: never cut (target_compact).
        text, _ = await asyncio.to_thread(handoff_text, targets, offer.tool)
        if not self._alive():
            return
        if text is None:
            await self._refuse(too_many_line(len(targets)))
            return
        if offer.tool == self.here:
            draft = self.draft()
        else:
            try:
                draft = await client.run_javascript(read_draft_script(offer.tool), timeout=5)
            except TimeoutError:
                draft = ''
            if not self._alive():
                return
        if isinstance(draft, str) and draft.strip() and draft.strip().splitlines() != text.splitlines():
            from .dialogs import confirm_dialog
            name = OPENS[offer.tool]
            if not await confirm_dialog(f'{offer.label}?', [f"The Targets box of {name['name']} in this tab holds unsent text. "
                                                            'It will be replaced.'],
                                        confirm=CONTINUE, cancel=CANCEL, note=f"Nothing starts until you select {name['run']}.",
                                        fallback=f'[data-start-offer="{offer.tool}"]'):
                return
            if not self._alive():
                return
        if offer.tool == self.here:
            await self.fill(text, handoff_script(offer.tool, targets, start_offers.SOURCE, text, go=False))
        else:
            client.run_javascript(handoff_script(offer.tool, targets, start_offers.SOURCE, text))


def attach(controller, scope, holder, *, here, fill, draft):
    """The Start box of the page of ``here`` in ``holder`` (``place()``); the page calls ``follow(state)`` in its poll."""
    return StartBox(controller, scope, holder, here=here, fill=fill, draft=draft)


def forget_search_script():
    """Take the search terms the box handed over, and their entry, out of the tab's storage."""
    keys = [OPENS[SEARCH]['draft'], 'cn-tool-handoff-' + SEARCH]
    return f'for (const key of {json.dumps(keys)}) {{ try {{ sessionStorage.removeItem(key); }} catch (error) {{}} }}'


def expire(client, built=None):
    """End the tab's prefill: the router calls it when a tool (``built``) has been built, whichever tool, so a prefill
    is taken by the very next page or by none (a second offer chosen before the first tool opened never waits for a
    later visit). The terms handed to Configuration Search are in the tab's storage, where that page reads and removes
    them; when another tool is built after the box sent some, they are removed here (the page may have been left
    before it read them). Nothing is sent unless the box handed terms over."""
    from .scope import tab_state
    state = tab_state(client)
    state.pop(PREFILL, None)
    if built != SEARCH and state.pop(SEARCH_SENT, None):
        client.run_javascript(forget_search_script())


def _pending(client, tool):
    from .scope import tab_state
    entry = tab_state(client).get(PREFILL)
    if not isinstance(entry, dict) or entry.get('tool') != tool:
        return None, ''
    return entry, lookup_inputs.handoff_banner(tool, entry.get('entry'))


def prefill_note(client, tool):
    """The note of a page that only the Start box can open with a prefill (Site Demobilization), drawn
    here, or None: without a prefill for ``tool`` waiting in the tab the page gets no element at all."""
    return lookup_inputs.handoff_note() if _pending(client, tool)[1] else None


def take_prefill(client, tool, scope, field, run, note, *, hidden=False):
    """What Site Demobilization does when it is built, with the note ``prefill_note`` gave it:
    if the Start box opened it, the text goes into ``field``, ``note`` says where it came from and the focus goes to
    ``run`` (``lookup_inputs``, as for "Ping these"). Nothing runs. ``hidden``: the page shows its setup card instead
    of the form, so the text is kept in the field and nothing is said or focused. Returns whether there was a prefill."""
    entry, text = _pending(client, tool)
    if note is None or not text:
        return False
    field.set_value(entry['text'])
    if hidden:
        return True
    note.set_text(text)
    note.set_visibility(True)

    async def offer_focus():
        # After a round trip, as ``show_handoff`` runs it: by then the browser has drawn this page and taken the one
        # that was left out of the document, so the focus its button held is free to offer to Run.
        try:
            await client.run_javascript('true', timeout=5)
        except TimeoutError:
            return
        if scope.alive and not note.is_deleted:
            client.run_javascript(lookup_inputs.handoff_script(run.html_id, note.html_id, [field.html_id]))
    scope.timer(0, offer_focus, once=True)
    return True
