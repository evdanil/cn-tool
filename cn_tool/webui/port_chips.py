"""Toggle chips under a TCP ports box (R4-07, finding S11): 22, 23, 80, 443 and 3389.

The text field stays the truth. A chip is pressed when its port is in the field, a press adds the port to the end of
what the user typed (``22`` becomes ``22, 443``) and an unpress removes exactly that port, and the other text is kept
as it was. The chips read the field as ``cn_tool.utils.validation.parse_tcp_ports`` does: a comma separates ports and
a port is 1 to 5 ASCII digits worth 1 to 65535 (``0443`` is 443). Nothing else is a port to a chip: ``20-25`` is a
range the validator refuses, so it presses no chip (the error label says so on Run), and ``22 443`` is one refused item.
At most ``MAX_TCP_PORTS`` distinct ports are in the field: with that many, a chip that is not pressed is disabled and a
line of text says why (the chip's ``aria-describedby``).

The pure functions are ``ports_in``, ``toggled``, ``added`` and ``removed``; ``attach`` draws the chips under a field
and keeps them in step with it, whoever changes it (typing, a restored draft, Run again, a handoff). A press is
sent as the port number: the browser toggles it in what the box holds at that moment and writes the box as a typed
edit (undoable) that sends its ``input`` event, so the draft listener (``sessionStorage``) sees it as typed, and presses
closer together than a round trip and typing never lose each other. The server's copy is set to the expected text at once
(without an update to the browser) so that a Run straight after a press reads it.
"""
import json
import re

from cn_tool.utils.validation import MAX_TCP_PORTS

CHIPS = ((22, 'SSH'), (23, 'Telnet'), (80, 'HTTP'), (443, 'HTTPS'), (3389, 'RDP'))
GROUP_LABEL = 'Add or remove common ports:'
_PORT = re.compile(r'[0-9]{1,5}')

CSS = '''
.cn-port-chips { display:flex; flex-direction:column; gap:4px; width:100%; }
.cn-port-chip-group { display:flex; flex-wrap:wrap; align-items:center; gap:6px; width:100%; }
.cn-port-chip-label { color:var(--cn-muted); font-size:var(--cn-text-small); }
.cn-port-chip.q-btn { min-height:32px; padding:0 10px; color:var(--cn-link); }
.cn-port-chip.q-btn[disabled] { color:var(--cn-muted); }
.cn-port-chip-note:empty { display:none; }
/* Quasar's outline button sets its background transparent in a layer that beats unlayered rules, even !important ones. */
@layer overrides {
  .cn-port-chip.q-btn { background:var(--cn-panel) !important; }
  .cn-port-chip.q-btn:hover:not([disabled]) { background:var(--cn-action-hover) !important; }
  .cn-port-chip.q-btn[aria-pressed=true] { background:var(--cn-action-hover) !important; box-shadow:inset 0 -3px var(--cn-focus); font-weight:700; }
}
@media (forced-colors:active) {
  .cn-port-chip.q-btn[aria-pressed=true] .q-btn__content { forced-color-adjust:none; color:HighlightText; background:Highlight; padding:0 4px; }
}
'''


def _port_of(item):
    """The port one comma-separated item of the field is (what ``parse_tcp_ports`` accepts), else None."""
    item = item.strip()
    if _PORT.fullmatch(item) and 1 <= int(item) <= 65535:
        return int(item)
    return None


def ports_in(text):
    """The distinct ports the field holds, in order; items that are not a port are not counted."""
    return tuple(dict.fromkeys(port for port in map(_port_of, (text or '').split(',')) if port is not None))


def added(text, port):
    """``text`` with ``port`` at its end (``''`` -> ``'443'``, ``'22'`` -> ``'22, 443'``); unchanged when it is in."""
    text = text or ''
    if port in ports_in(text):
        return text
    kept = text.rstrip().rstrip(',').rstrip()
    return f'{kept}, {port}' if kept else str(port)


def removed(text, port):
    """``text`` without any item that is ``port`` (``'22, 443'`` -> ``'22'``), the rest as typed; the blank items of the
    comma list (``'22,,443'``, a trailing comma) go too."""
    parts = (text or '').split(',')
    if not any(_port_of(part) == port for part in parts):
        return text or ''
    kept = [part for part in parts if part.strip() and _port_of(part) != port]
    result = ','.join(kept)
    return result.lstrip() if _port_of(parts[0]) == port else result


def toggled(text, port):
    """The field's text after a press of ``port``'s chip; a port that is not in a full field is not added."""
    held = ports_in(text)
    if port in held:
        return removed(text, port)
    return added(text, port) if len(held) < MAX_TCP_PORTS else (text or '')


def chip_states(text):
    """``[(port, pressed, disabled)]`` for the chips: disabled is a chip that is not pressed while the field is full."""
    held = ports_in(text)
    full = len(held) >= MAX_TCP_PORTS
    return [(port, port in held, full and port not in held) for port, _ in CHIPS]


# The same reading and toggling as ``ports_in``, ``added`` and ``removed`` above (a test runs both on a table of texts). It runs
# in the browser on what the box holds now, so presses closer together than a round trip and typing never lose each other.
TOGGLE_JS = '''const portOf = (item) => { item = item.trim(); return /^[0-9]{1,5}$/.test(item) && +item >= 1 && +item <= 65535 ? +item : null; };
const toggled = (text, port) => {
    const parts = text.split(',');
    const held = new Set(parts.map(portOf).filter((value) => value !== null));
    if (held.has(port)) {
        const kept = parts.filter((part) => part.trim() && portOf(part) !== port).join(',');
        return portOf(parts[0]) === port ? kept.trimStart() : kept;
    }
    if (held.size >= %d) return text;
    const base = text.trimEnd().replace(/,+$/, '').trimEnd();
    return base ? base + ', ' + port : String(port);
};''' % MAX_TCP_PORTS

# A press toggles the port in the box as a typed edit (Ctrl+Z undoes it) and the box sends its own ``input`` event, which
# the draft listener and the server see. The focus is where it was (the chip's button, or wherever the user went since).
WRITE_JS = '''(() => {
%s
const root = document.getElementById(%s);
const input = root?.matches('input') ? root : root?.querySelector('input');
if (!input) return;
const text = toggled(input.value, %d);
if (text === input.value) return;
const active = document.activeElement;
input.focus({preventScroll: true});
input.setSelectionRange(0, input.value.length);
let done = false;
try { done = document.execCommand(text ? 'insertText' : 'delete', false, text); } catch (error) { done = false; }
if (!done || input.value !== text) {
    input.value = text;
    input.dispatchEvent(new Event('input', {bubbles: true}));
}
const back = active?.closest?.('button') ?? active;  // a click focuses Quasar's helper inside the button
if (back && back !== input && back !== document.body) back.focus({preventScroll: true});
})()'''


class _Gate:
    """What a bound ``enabled`` of the field is forwarded to: the chips follow the field (disabled while its draft is
    restored, with the Run button's own rule)."""

    def __init__(self, change):
        self._change = change
        self._on = True

    @property
    def enabled(self):
        return self._on

    @enabled.setter
    def enabled(self, value):
        self._on = bool(value)
        self._change()


def attach(field, preview=None):
    """Draw the chips right under ``field`` (the TCP ports box) and keep them in step with it. ``preview`` is the Targets
    box's live line, which is told this is the box that holds the ports (its warning for many hosts)."""
    from nicegui import ui

    from . import texts
    from .scope import add_once

    client = ui.context.client
    add_once(client, 'port-chips', css=CSS)
    if preview is not None:
        preview.use_ports(field)
    with ui.column().classes('cn-port-chips cn-ping-port-chips gap-1') as wrapper:
        group = ui.row().classes('cn-port-chip-group')
        with group:
            caption = ui.label(GROUP_LABEL).classes('cn-port-chip-label')
            buttons = {}
            for port, name in CHIPS:
                button = ui.button(f'{port} {name}').props('outline dense no-caps type=button').classes('cn-port-chip')
                button._props['aria-pressed'] = 'false'
                button._props['data-port'] = str(port)
                button.on('click', lambda _, port=port: press(port))
                buttons[port] = button
        group._props['role'] = 'group'
        group._props['aria-labelledby'] = caption.html_id
        note = ui.label('').classes('cn-muted cn-port-chip-note')
    parent = field.parent_slot.parent
    wrapper.move(parent, target_index=parent.default_slot.children.index(field) + 1)  # right under the box, before its error and help

    def refresh():
        states = chip_states(field.value)
        for port, pressed, blocked in states:
            button = buttons[port]
            props = dict(button._props)
            button._props['aria-pressed'] = 'true' if pressed else 'false'
            if blocked:
                button._props['aria-describedby'] = note.html_id
            else:
                button._props.pop('aria-describedby', None)
            button.set_enabled(gate.enabled and not blocked)
            if props != button._props:
                button.update()
        text = texts.port_limit_note(len(ports_in(field.value)), MAX_TCP_PORTS) if any(blocked for _, _, blocked in states) else ''
        if note.text != text:
            note.set_text(text)

    def press(port):
        # The browser toggles the port in what the box holds now and its ``input`` event tells the server. The server's
        # copy is set to the expected text at once only so that a Run straight after a press reads it (the box's echo
        # then makes it the truth); no update goes to the browser, which would toggle the port a second time.
        field._send_update_on_value_change = False
        try:
            field.set_value(toggled(field.value or '', port))
        finally:
            field._send_update_on_value_change = True
        ui.run_javascript(WRITE_JS % (TOGGLE_JS, json.dumps(field.html_id), port))

    gate = _Gate(refresh)
    field.bind_enabled_to(gate)
    field.on_value_change(lambda _: refresh())
    refresh()
    return wrapper
