"""
The cap on a Targets box (R3-09): a box holds what it can send, and an edit that would pass that is not made.

Why. A value the page sends to the server travels in one socket message. NiceGUI's own client drops a message of
999,900 characters or more (it logs "Payload size ... exceeds the maximum allowed limit" in the browser's console and
shows a popup that goes after five seconds) and the server (engine.io's ``max_http_buffer_size``, 1,000,000 bytes)
closes the connection for one it receives over that size, so a paste of about a megabyte never reached the server: no
live line, no value. The limit is not raised (owner's ruling); the box is capped, in the browser, before anything is sent.

The measure is the size the value has on the wire, not a count of characters. The value is sent as a string inside a JSON
string inside the event, so ``wire_bytes(text)`` is the UTF-8 length of ``JSON.stringify(JSON.stringify(text))``: an
address is one byte a character and a line break three, so a list of 70,000 addresses fits, and a control character is
seven. The event's own fields add about 150 bytes. ``BUDGET`` is 900,000, which leaves ``ENVELOPE_BYTES`` and a margin
under the lower of the two limits (``tests/test_webui_target_cap.py`` pins both, read from NiceGUI). The Python function
and the script compute the same number (a table of texts tests it in the browser).

What the browser does. ``cnTargetsCap.guard`` listens for the box's ``input`` (and the end of an IME composition) before
anything else does. An edit that would leave the box over the budget is undone: the box keeps what it held before the
edit (nothing is dropped from it, the edit is refused whole, so a paste is never cut short in silence), the box is put
back before anything else reads it (Quasar, the draft listener and so the server only ever see what fits), and the
message under the box says so. The next edit that fits takes the message away. A composition (IME) is never undone while it runs; at its end an over-budget result is put back to what the box held
before it began, and the draft holds that. Quasar is then told (an ``input`` event of the guard's own): it holds back
only a composition of CJK text, so of any other (digits, Latin letters, a dead key's accent) it has taken each step
that fitted as an edit and sent it, and it and the server would hold the last such step: Quasar would write that
step back into the box at its next redraw, and Run would send it. A redraw while the composition is still on is the
same write, and a write into a box ends its composition with no ``compositionend``: while the box holds a step that
Quasar was not given, the guard does not let the box's value be written (``hidden``), and any other write during a
composition ends the composition for the guard too, so it never waits for an end that will not come. A draft stored over the budget (from a version without the cap) is
replaced by what the box then holds when it is refused on restore. The server never writes the box a value over the budget: see
``target_compact`` (the handoff) and ``lookup_inputs.typed_text``.
"""
import json
import re

#: What a value may cost on the wire (see ``wire_bytes``), well under what NiceGUI's client will send.
BUDGET = 900_000
#: What the event's own fields take (``42["event",{"id":..,"client_id":..,"listener_id":..,"args":[..]}]``), with room.
ENVELOPE_BYTES = 1_024
#: The smaller of the two limits: NiceGUI's client drops a message of 1,000,000 - 100 characters or more.
TRANSPORT_LIMIT = 1_000_000 - 100
#: The worst a character costs (a control character: ``\\\\u0001``); a text shorter than ``BUDGET // 7`` always fits.
WORST_WIRE_BYTES_PER_CHAR = 7

MESSAGE = ('Too long: this list is larger than a Targets box can send (about 900 KB). Split the list, use ranges or '
           'CIDR, or use a file with the command line. The box keeps what it had.')

#: The ``sessionStorage`` key of each page's Targets draft (``subnets`` and the Monitor write them).
DRAFT_KEYS = {'subnet': 'cn-tool-draft-subnet', 'ip': 'cn-tool-draft-ip', 'ping': 'cn-tool-draft-ping',
              'monitor': 'cn-tool-draft-monitor-targets'}

_LONE_SURROGATE = re.compile('[\ud800-\udfff]')

SCRIPT = '''
window.cnTargetsCap = window.cnTargetsCap || {
  budget: %d,
  wire(value) { return new TextEncoder().encode(JSON.stringify(JSON.stringify(value))).length; },
  over(value) { return value.length * %d + 6 > this.budget && this.wire(value) > this.budget; },
  guard(input, messageId, draftKey) {
    if (!input || input.cnCapGuard) return;
    input.cnCapGuard = true;
    // ``accepted`` is the last value the box held that fits: taken when an edit or a composition begins (never again
    // inside a composition), and after every check that passes. A refusal puts it back.
    let accepted = this.over(input.value) ? '' : input.value;
    let composing = false;
    let telling = false;
    // A value written into a box ends its composition there, and the browser sends no compositionend for it. Quasar
    // writes the value it holds whenever it draws the box again (any update of the field from the server, the answer
    // to an earlier step among them), and the server, a set and a restore write theirs.
    // ``hidden``: the box holds a step of the running composition that was kept from Quasar (it is over the budget), so
    // Quasar holds an older one, the last step that fitted. That write is not made: it would leave that step in the
    // box as text and the guard waiting for an end that never comes, so the rest of the composition would be taken
    // as steps and never refused. The composition goes on to its end, where the box is kept whole or put back whole.
    // Any other write during a composition is made, and it is the end of the composition for the guard as well.
    let hidden = false;
    const native = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), 'value');
    if (native?.get && native?.set) Object.defineProperty(input, 'value', {configurable: true, enumerable: true,
      get() { return native.get.call(this); },
      set(value) {
        if (composing && hidden) return;
        if (composing && String(value) !== native.get.call(this)) composing = false;
        native.set.call(this, value);
      }});
    const tell = () => {  // an ``input`` event of the guard's own: Quasar and the draft listener read the box again
      telling = true;
      try { input.dispatchEvent(new Event('input', {bubbles: true})); } finally { telling = false; }
    };
    const show = on => {
      const note = document.getElementById(messageId);
      if (!note) return;
      note.cnText = note.cnText || note.textContent;
      note.style.display = on ? '' : 'none';
      if (on) {  // cleared and set again, so that a second refusal is announced as well as the first
        note.textContent = '';
        requestAnimationFrame(() => { note.textContent = note.cnText; });
      }
    };
    const refuse = () => {
      const kept = this.over(accepted) ? '' : accepted;
      input.value = kept;  // before Quasar and the draft listener read the box: they and the server only ever see ``kept``
      try { if (draftKey) sessionStorage.setItem(draftKey, kept); } catch (e) { /* a private tab */ }
      show(true);
    };
    input.addEventListener('compositionstart', () => {  // a second start inside a composition (Chromium sends one) keeps the first
      if (composing) return;
      composing = true;
      hidden = false;
      accepted = this.over(input.value) ? '' : input.value;
    }, true);
    input.addEventListener('beforeinput', () => { if (!composing) accepted = input.value; }, true);
    input.addEventListener('input', event => {
      if (telling) return;  // the guard's own event (compositionend): the box holds the kept list, the message stays
      if (composing || event.isComposing) {  // never undone mid-composition; nothing over the budget goes further
        hidden = this.over(input.value);  // a later step that fits again is given to Quasar, which then holds the box's text
        if (hidden) { event.stopImmediatePropagation(); show(true); }
        return;
      }
      if (this.over(input.value)) refuse(); else { accepted = input.value; show(false); }
    }, true);
    input.addEventListener('compositionend', () => {  // never stopped: Quasar ends its own composing state with it
      const kept = hidden;
      composing = hidden = false;
      if (!this.over(input.value)) { accepted = input.value; show(false); if (kept) tell(); return; }
      refuse();
      // Quasar and the draft listener read the box again. Quasar took the steps that fitted as edits (it holds back
      // only CJK text), so without this it and the server hold the last of them, not what the box now shows. Where
      // it did hold the composition back, it ignores this event and reads the box at its own compositionend.
      tell();
    }, true);
  },
};
''' % (BUDGET, WORST_WIRE_BYTES_PER_CHAR)


def wire_bytes(text):
    """The size of ``text`` as a Targets box's value goes on the wire: the UTF-8 length of the JSON of its JSON (what
    ``cnTargetsCap.wire`` computes in the browser). A lone surrogate is escaped as JavaScript does; a pair is one
    character."""
    text = (text or '').encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
    inner = json.dumps(text, ensure_ascii=False)
    inner = _LONE_SURROGATE.sub(lambda found: '\\u%04x' % ord(found.group()), inner)
    return len(json.dumps(inner, ensure_ascii=False).encode('utf-8'))


def too_long(text):
    """True when ``text`` is more than a Targets box can send."""
    text = text or ''
    return len(text) * WORST_WIRE_BYTES_PER_CHAR + 6 > BUDGET and wire_bytes(text) > BUDGET


def guard_js(message_id, tool):
    """A JavaScript statement for a script in which ``input`` is the Targets box's textarea."""
    return f'window.cnTargetsCap.guard(input, {json.dumps(message_id)}, {json.dumps(DRAFT_KEYS[tool])});'
