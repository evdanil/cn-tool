"""Recent and pinned sets on a Targets box (R4-01, tracker S2): the button and the panel it opens.

``attach(controller, tool, field, preview, scope)`` puts one native button, **Recent and pinned** (``aria-expanded``,
``aria-controls``), just before the live line that ``target_preview.attach`` drew under the box (beside it, not in it:
the line itself adds no tab stop), and under it a panel that is built when it is opened: the pinned sets (each with **Unpin**), the recent ones
(``controller.recent_requests``), and a name field with **Pin** for what the box holds now. Everything is a native
button, nothing is a menu or a portal, nothing polls, and the page's one polite region is not used: a refusal is an
alert in the panel and a change moves the focus.

Choosing a set puts its text in the box (and the tab's draft, as Retry does) and nothing runs (D5). The box keeps what
the user typed: a set is text, never the lines it expands to. The server writes the box, so the browser's guard
(``target_cap``) does not see it: a set over the budget is refused here with the guard's own message and the box keeps
what it had. When the box holds text that is not the set's the user is asked first (``dialogs.confirm_dialog``), as
"Ping these" asks. The rules and the file are ``target_sets`` and ``prefs``.

The command palette (R4-03) lists the same sets: ``attach`` hands the tab's shell a ``Sets`` (``PageShell.sets``, given
back when the tool is left), whose ``use(text)`` is the panel's own choice.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

from . import prefs, target_cap, target_sets
from .lookup_inputs import USED_EVENT

CSS = """
.cn-target-sets { width:100%; min-width:0; flex-direction:row; flex-wrap:wrap; align-items:center; gap:4px 8px; }
.cn-target-sets > .cn-target-preview { flex:1 1 5rem; min-width:0; width:auto; }  /* the live line shares the button's row: a form that fits a phone's screen still does */
.cn-target-sets > .q-btn.q-btn--dense { min-height:24px; padding:0 4px; }
.cn-target-sets > .cn-target-sets-panel { flex:0 0 100%; }
@media(max-width:420px) { .cn-target-sets > .q-btn.q-btn--dense { font-size:.8125rem; } .cn-target-sets > .q-btn .q-icon { display:none; }  /* aria-expanded says it; the room goes to the live line */ .cn-target-sets { column-gap:4px; } }
.cn-target-sets-panel { width:100%; gap:8px; padding:10px 12px; border:1px solid var(--cn-line-soft); border-radius:6px; min-width:0; }
.cn-target-sets-panel ul { list-style:none; margin:0; padding:0; width:100%; }
.cn-target-sets-panel li { display:flex; align-items:center; gap:4px; min-width:0; }
.cn-target-sets-panel .cn-target-set { flex:1 1 auto; min-width:0; text-align:left; }
.cn-target-sets-panel .cn-target-set .q-btn__content { white-space:normal; text-align:left; justify-content:flex-start; overflow-wrap:anywhere; }
@media(min-width:800px) {  /* Ping's form is a grid with every place named (ping.py): this row, which holds the live line, is the one under the helper line (row 6) */
  .cn-ping-form > .cn-target-sets { grid-column:1; grid-row:7; }
}
.cn-target-sets-head { font-weight:600; }
.cn-target-sets-error { color:var(--cn-error-ink); overflow-wrap:anywhere; }
.cn-target-sets-pin { gap:4px; width:100%; }
"""
LABEL = 'Recent and pinned'
CHOOSE_TITLE = 'Replace the Targets text?'
REPLACE = 'Replace'
KEEP = 'Keep what is there'


@dataclass(frozen=True)
class Sets:
    """A page's sets as the command palette needs them: ``toggle`` is the **Recent and pinned** button (the sets are
    offered while it shows), ``entries()`` (a coroutine) reads ``(pinned, recent)`` of the tool, the file off the event
    loop, and ``use(text)`` (a coroutine) puts a set in the box as a choice in the panel does."""
    tool: str
    toggle: object
    entries: object
    use: object


def replace_lines(tool_name):
    return [f'The Targets box of {tool_name} holds text that is not this set. It will be replaced.',
            'Nothing starts until you select Run.']


def attach(controller, tool, field, preview, scope):
    """Draw the button and its panel at the top of ``preview.box``; ``field`` is the page's Targets box. Returns the
    toggle button."""
    from nicegui import ui

    from .dialogs import confirm_dialog
    from .results_first import focus_field, form_field
    from .scope import add_once
    from .texts import TOOL_NAMES

    client = ui.context.client
    add_once(client, 'target-sets', css=CSS)
    draft_key = json.dumps(target_cap.DRAFT_KEYS[tool])
    tool_name = TOOL_NAMES.get(tool, tool)
    shown = {'open': False, 'pinned': [], 'recent': []}
    parent = preview.box.parent_slot.parent
    with preview.box.parent_slot:  # beside the live line, not in it: the line adds no tab stop
        with ui.column().classes('cn-target-sets') as holder:
            toggle = ui.button(LABEL, on_click=lambda: toggle_panel()).props(
                'flat dense no-caps icon-right=expand_more aria-expanded=false data-target-sets-toggle')
            with ui.column().classes('cn-target-sets-panel').props(
                    f'role=group aria-label="{LABEL}" data-target-sets-panel') as panel:
                lists = ui.column().classes('w-full gap-1')
                with ui.column().classes('cn-target-sets-pin'):
                    _, name_field = form_field('input', 'Name for this set', props='aria-label="Name for this set"')
                    error = ui.label('').props('role=alert data-target-sets-error').classes('cn-target-sets-error')
                    ui.button('Pin what the box holds', on_click=lambda: pin()).props('outline dense no-caps data-target-sets-pin')
    holder.move(parent, parent.default_slot.children.index(preview.box))  # just before the live line
    preview.box.move(holder, target_index=1)  # and the live line joins its row: the button adds no height of its own
    panel.set_visibility(False)
    panel.on('keydown.escape', lambda: close(refocus=True))
    # An open panel is a list as of its opening: when the box takes the focus again (Edit after a run puts it there) it
    # is read again, so it never shows what was current before the run.
    field.on('focus', lambda: refill_open())
    toggle._props['aria-controls'] = panel.html_id
    toggle.bind_enabled_from(field, 'enabled')  # until the tab's draft is restored a set would be overwritten by it

    def alive():
        return scope.alive and not client.is_deleted and not panel.is_deleted

    def focus(element):
        if alive():
            client.run_javascript(f'document.getElementById({json.dumps(element.html_id)})?.focus()')

    def mark_open(on):
        shown['open'] = on
        toggle._props['aria-expanded'] = 'true' if on else 'false'
        toggle.update()
        panel.set_visibility(on)

    def close(refocus=False):
        if not alive():
            return
        mark_open(False)
        error.set_text('')
        if refocus:
            focus(toggle)

    async def refill_open():
        if alive() and shown['open']:
            await fill()

    async def toggle_panel():
        if not alive():
            return
        if shown['open']:
            close()
            return
        await fill()
        if alive() and not shown['open']:
            mark_open(True)

    async def fill():
        # The state file is read off the event loop (a slow or network home directory would stall every tab), and
        # only the newest read draws the lists: a focus and an Unpin a moment apart each start one.
        shown['reads'] = turn = shown.get('reads', 0) + 1
        pinned, hidden, problem = await asyncio.to_thread(target_sets.pinned_view)
        if not alive() or shown['reads'] != turn:
            return
        shown['pinned'] = target_sets.for_tool(pinned, tool)
        shown['recent'] = controller.recent_requests(tool)
        # Lists that would be the same are left as they are. Drawn again, every set is a new button, and a click on
        # the old one, sent before the browser has the new, names an element that is gone: nothing happened when a
        # set was chosen just after the box took the focus (which reads an open panel again).
        drawing = (problem, hidden, [(item['name'], item['text']) for item in shown['pinned']],
                   [(target_sets.recent_label(entry), entry['text']) for entry in shown['recent']])
        if drawing == shown.get('drawn'):
            return
        shown['drawn'] = None
        lists.clear()
        with lists:
            if problem:
                ui.label(f'Pinned sets are not available: {problem}').classes('cn-target-sets-error')
            ui.label('Pinned').classes('cn-target-sets-head')
            if hidden:
                ui.label(target_sets.hidden_line(hidden, prefs.state_path())).classes('cn-muted')
            if shown['pinned']:
                with ui.element('ul').props('aria-label=Pinned'):
                    for number, item in enumerate(shown['pinned']):
                        with ui.element('li'):
                            ui.button(target_sets.pinned_label(item), on_click=lambda n=number: choose('pinned', n)).props(
                                'flat dense no-caps data-set-kind=pinned').classes('cn-target-set')
                            # The name is the user's text: set as a prop value, never built into a props string (an emoji
                            # would arrive as surrogate escapes and the whole page's message would be refused).
                            unpin_button = ui.button('Unpin', on_click=lambda i=item: unpin(i['name'])).props(
                                'flat dense no-caps data-set-unpin')
                            unpin_button._props['aria-label'] = 'Unpin ' + item['name']
            else:
                ui.label('Nothing is pinned for this tool yet.').classes('cn-muted')
            ui.label('Recent').classes('cn-target-sets-head')
            if shown['recent']:
                with ui.element('ul').props('aria-label=Recent'):
                    for number, entry in enumerate(shown['recent']):
                        with ui.element('li'):
                            ui.button(target_sets.recent_label(entry), on_click=lambda n=number: choose('recent', n)).props(
                                'flat dense no-caps data-set-kind=recent').classes('cn-target-set')
            else:
                ui.label('A run adds its targets here.').classes('cn-muted')
        shown['drawn'] = drawing

    async def say(text):
        # Emptied first, so that the same refusal twice is announced twice.
        error.set_text('')
        if text:
            await asyncio.sleep(0.05)
            if alive():
                error.set_text(text)

    async def choose(kind, number):
        if not alive():
            return
        items = shown[kind]
        if number < len(items):
            await use(items[number]['text'])

    async def use(text, *, show=False):
        """Put a set's text in the box. ``show``: the choice came from the command palette, so a refusal, which is said
        in the panel, opens the panel."""
        if not alive():
            return
        refusal = target_sets.use_refusal(text)
        if refusal:
            if show and not shown['open']:
                await fill()
                if not alive():
                    return
                mark_open(True)
            await say(refusal)
            return
        current = field.value or ''
        if current.strip() and current.strip() != text.strip():
            if not await confirm_dialog(CHOOSE_TITLE, replace_lines(tool_name), confirm=REPLACE, cancel=KEEP,
                                        fallback='[data-target-sets-toggle]'):
                return
            if not alive():
                return
        field.set_value(text)  # the live line follows; the draft is written here, as Retry writes it
        # The handoff note is about the targets as they arrived: the set replaces them, so the note goes (the event is
        # the one its own listener takes; there is no note on a page that was not opened by a handoff).
        client.run_javascript(f'try {{ sessionStorage.setItem({draft_key}, {json.dumps(text)}); }} catch (error) {{}} '
                              f"document.querySelector('[data-handoff-note]')?.dispatchEvent(new CustomEvent({json.dumps(USED_EVENT)}));")
        close()
        focus_field(client, field)

    async def pin():
        if not alive():
            return
        problem = await asyncio.to_thread(target_sets.pin_set, tool, name_field.value or '', field.value or '')
        if not alive():
            return
        if problem:
            await say(problem)
            return
        name = (name_field.value or '').strip()
        name_field.set_value('')
        # The browser's box is emptied at once, in the browser too: the server's own clear reaches a box that has loopback
        # off a moment later, and would take what the user has typed by then.
        client.run_javascript(f'(() => {{ const box = document.getElementById({json.dumps(name_field.html_id)}); '
                              "const input = box?.matches('input') ? box : box?.querySelector('input'); "
                              "if (input) { input.value = ''; input.dispatchEvent(new Event('input', {bubbles: true})); } })()")
        await say('')
        await fill()
        focus_new(name)

    def focus_new(name):
        index = next((n for n, item in enumerate(shown['pinned']) if item['name'] == name), None)
        if index is None or not alive():
            return
        # The pinned list's buttons are in order: the index-th one with data-set-kind=pinned.
        client.run_javascript(f'document.querySelectorAll("[data-target-sets-panel] [data-set-kind=pinned]")[{index}]?.focus()')

    async def unpin(name):
        if not alive():
            return
        problem = await asyncio.to_thread(target_sets.unpin_set, tool, name)
        if not alive():
            return
        if problem:
            await say(problem)
            return
        await say('')
        await fill()
        focus(toggle)

    async def entries():
        pinned, _, _ = await asyncio.to_thread(target_sets.pinned_view)
        return target_sets.for_tool(pinned, tool), controller.recent_requests(tool)

    from .shell import page_shell
    shell = page_shell(client)
    if shell is not None:  # the command palette lists this page's sets until the tool is left (PageShell.set_active)
        shell.sets = Sets(tool, toggle, entries, lambda text: use(text, show=True))
    return toggle
