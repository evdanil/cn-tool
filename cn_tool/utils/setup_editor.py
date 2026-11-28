"""
The terminal's Application Setup: the screens of "All settings" and the one save both of its paths use.

``cn_tool/modules/setup.py`` (menu ``s``) lists the plugins' curated settings first and opens these screens with
``a``. Which settings exist, what a valid value is and how the file is written is ``cn_tool/utils/config_editor.py``,
shared with the web Settings page; this module only draws and asks. It offers ``terminal_fields``: every setting of
the page but ``TERMINAL_EXCLUDED_KEYS``.

The module never imports the keyboard: ``run_all_settings`` is handed ``ask`` (``read_user_input``) and ``pause``
(``press_any_key``) by ``setup.py``, so a test that scripts the menu scripts these screens too. Every name and value
is escaped before it is printed: the console reads ``[cache]`` as a style tag and would print nothing for it.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from rich.cells import cell_len, set_cell_size
from rich.markup import escape

from cn_tool.utils import config_editor as editor
from cn_tool.utils.config import coerce_config_value, user_config_path, whole_number_rule

if TYPE_CHECKING:
    from cn_tool.core.base import ScriptContext

WRITER = "the cn Setup menu"  # named in the comment of a file these screens create over an earlier one
MATCH_LIMIT = 20  # a search shows this many rows and counts the rest
ROW_WIDTH = 79
_MIN_VALUE = 18
_SOURCE_WIDTH = len("earlier file")
# Settings no plugin lists that are still set in memory after a save, each with the reason.
_ALSO_APPLIED: Dict[str, str] = {
    "ad_uri": "the AD connection test offered after it reads ctx.cfg",
    "ping_parallel_probes": "the status block's Ping probes row reads ctx.cfg, and the key is read where it is used",
}
THIS_FILE, EARLIER_FILE, DEFAULT_SECTION, DEFAULT = "this file", "earlier file", "[DEFAULT]", "default"
CHANGED_ON_DISK = ("The file changed on disk after it was read, so nothing was saved. It was read again: check the "
                   "value and enter it once more.")
APPLIED = "Setting updated and applied."
RESTART = "Setting saved. Full effect requires an application restart."
NEXT_START = "Setting saved. cn uses it from its next start."

Ask = Callable[..., str]
Pause = Callable[..., None]


# --- The files ---------------------------------------------------------------------------------------------------

def target_and_chain(cfg: Mapping[str, Any]) -> Tuple[Path, List[Path]]:
    """
    The file Setup edits and the files this run reads, in order: the last of ``cfg['config_paths']`` (``-c FILE``
    when cn was started with one, else ``~/.cn``), which is the file the web page edits. A context without the key
    (a test's) edits ``~/.cn``. An earlier entry that is the edited file itself (``cn -c ~/.cn``) is left out.
    """
    paths = [Path(path) for path in cfg.get("config_paths") or ()]
    if not paths:
        home = user_config_path()
        return home, [home]
    target = paths[-1]
    same = os.path.realpath(target)
    return target, [path for path in paths[:-1] if os.path.realpath(path) != same] + [target]


def editing_line(target: Path) -> str:
    """``Editing FILE``, and that the first save creates it when it is not there (plain text: escape it)."""
    missing = "" if target.exists() else " (not there yet: the first save creates it)"
    return f"Editing {target}{missing}"


def curated_target_line(cfg: Mapping[str, Any]) -> str:
    """The line the curated screens print: ``Editing FILE`` with ``cn -c FILE``, nothing for a run without it."""
    target, _chain = target_and_chain(cfg)
    return "" if os.path.realpath(target) == os.path.realpath(user_config_path()) else editing_line(target)


def _earlier(chain: Sequence[Path]) -> List[Path]:
    return [path for path in chain[:-1] if path.is_file()]


def _base_text(chain: Sequence[Path]) -> str:
    """What a file that does not exist yet starts from: the ``cn init`` template, or a short overlay."""
    earlier = _earlier(chain)
    if earlier:
        return editor.overlay_header(earlier, WRITER)
    from cn_tool.utils.config import sample_config_text

    return sample_config_text()


class Session:
    """One visit to "All settings": the fields, the edited file as last read and what it inherits."""

    def __init__(self, cfg: Mapping[str, Any]) -> None:
        fields, _template = editor.catalogue()
        self.fields = editor.terminal_fields(fields)
        self.sections = list(dict.fromkeys(item.section for item in self.fields))
        self.target, self.chain = target_and_chain(cfg)
        self._schema: Optional[Mapping[str, Mapping[str, Any]]] = None
        self.document = editor.load_document(self.target)
        self.inherited: Dict[str, Tuple[str, Any]] = {}
        self.reload()

    def reload(self) -> None:
        self.keep(editor.load_document(self.target))

    def keep(self, document: editor.Document) -> None:
        """Take ``document`` as the file's state (what a save returned, or a fresh read)."""
        self.document = document
        earlier = [editor.load_document(path) for path in self.chain[:-1]]
        self.inherited = editor.inherited_values(self.fields, earlier, document)

    def spec(self, key: str) -> Mapping[str, Any]:
        """The merged schema entry of ``key`` (a plugin's entry refines the base one)."""
        if self._schema is None:
            from cn_tool.core.loader import collect_plugin_schemas
            from cn_tool.utils.config import BASE_CONFIG_SCHEMA

            self._schema = collect_plugin_schemas(BASE_CONFIG_SCHEMA)
        return self._schema.get(key, {})

    def in_section(self, section: str) -> List[editor.Field]:
        return [item for item in self.fields if item.section == section]


# --- What a row and a detail say ---------------------------------------------------------------------------------

def section_title(section: str) -> str:
    """``Cache [cache]``: the page's title and the section's name in the file."""
    return f"{editor.SECTION_TITLES.get(section, section.replace('_', ' ').title())} [{section}]"


def setting_name(item: editor.Field) -> str:
    return f"[{item.section}] {item.ini_key}"


def _shown(item: editor.Field, raw: Optional[str]) -> str:
    """A value as a screen may show it: never an ``[auth]`` value that is neither the default nor a variable."""
    if editor.hides_value(item, raw):
        return editor.HIDDEN_AUTH
    return editor.shown_value(item, raw) or "(empty)"


def _without(session: Session, item: editor.Field) -> Tuple[str, str, str]:
    """What applies when this file does not set ``item``: (value, the row's source, the detail's source)."""
    if item.key in session.inherited:
        value, source = session.inherited[item.key]
        if isinstance(source, str):  # "[DEFAULT] in <file>"
            return _shown(item, value), DEFAULT_SECTION, source
        return _shown(item, value), EARLIER_FILE, f"{EARLIER_FILE}: {source}"
    return item.default or "not set", DEFAULT, DEFAULT


def value_and_source(session: Session, item: editor.Field) -> Tuple[str, str, str]:
    """(value, the row's source, the detail's source) of ``item`` as the files say, which the next start uses."""
    current = editor.file_value(session.document, item)
    if current is not None:
        return _shown(item, current), THIS_FILE, THIS_FILE
    return _without(session, item)


def _plain(text: str) -> str:
    """
    ``escape`` for text that no style tag follows. Rich doubles a final backslash so that a tag after it stays a
    tag; with no tag after it both would be printed, and ``C:\\stats\\`` would read as a value it is not.
    """
    escaped = escape(text)
    return escaped[:-1] if escaped.endswith("\\\\") and not text.endswith("\\\\") else escaped


def _chosen(answer: str, count: int) -> Optional[int]:
    """
    The index of the row ``answer`` numbers, None for a number that is no row; ``answer`` is all digits.

    ``str.isdecimal``, not ``isdigit``, decides what a number is: ``int`` cannot read a superscript two.
    """
    return int(answer) - 1 if 1 <= int(answer) <= count else None


def _cut(text: str, width: int) -> str:
    return text if cell_len(text) <= width else set_cell_size(text, max(width - 1, 0)) + "…"


def row_text(number: int, name: str, value: str, source: str, name_width: int) -> str:
    """One row as console markup, at most ``ROW_WIDTH`` columns: the number, the name, the value (cut), the source."""
    room = max(_MIN_VALUE, ROW_WIDTH - 5 - name_width - 2 - _SOURCE_WIDTH)
    value = " ".join(part.strip() for part in value.splitlines()) if "\n" in value else value  # a continued value
    shown = set_cell_size(_cut(value, room), room)
    return f"[green]{number:>3}.[/green] {_plain(set_cell_size(name, name_width))} {_plain(shown)} [dim]{escape(source)}[/dim]"


def section_rows(session: Session, items: Sequence[editor.Field], names: Sequence[str]) -> List[str]:
    """The rows of a list of settings, under the names given (the INI key in a section, ``[section] key`` in a search)."""
    width = max((cell_len(name) for name in names), default=0)
    rows = []
    for number, (item, name) in enumerate(zip(items, names), start=1):
        value, source, _detail = value_and_source(session, item)
        rows.append(row_text(number, name, value, source, width))
    return rows


def kind_text(item: editor.Field) -> str:
    """What may be typed for ``item``, in one sentence."""
    if item.type == "bool":
        return "true or false."
    if item.type == "int":
        if item.minimum is not None and item.maximum is not None:
            rule = whole_number_rule({"min": item.minimum, "max": item.maximum})
            return rule[0].upper() + rule[1:] + "."
        return "A whole number."
    if item.choices:
        return "One of: " + ", ".join(item.choices) + "."
    if item.type == "list[str]":
        return "A list, separated by commas."
    if item.section == "auth":
        return "The name of an environment variable, never a password."
    if item.key == "api_endpoint":
        return "An http:// or https:// URL."
    if item.type == "path":
        folder = item.ini_key == "directory" or item.ini_key.endswith("_directory")
        return "The path of a folder." if folder else "The path of a file."
    if item.regex:
        return "A regular expression that may hold " + ", ".join("{" + name + "}" for name in item.regex) + "."
    if item.regex is not None:
        return "A regular expression."
    return "Text."


def detail_lines(session: Session, item: editor.Field) -> List[str]:
    """What is printed above the prompt of a setting, as console markup: no line is cut, the console wraps."""
    name = setting_name(item)
    lines = [f"[bold]{escape(f'{item.label}, {name}' if item.common else name)}[/bold]"]
    if item.help:
        lines.append(f"  [dim]{escape(item.help)}[/dim]")
    if item.example and item.example != item.default:
        lines.append(f"  Template example: {_plain(item.example)}")
    value, _row, source = value_and_source(session, item)
    now = f"  Now: {_plain(value)} ({_plain(source)})"
    if editor.file_value(session.document, item) is not None:
        below, _row, below_source = _without(session, item)
        now += f". Without it: {_plain(below)} ({_plain(below_source)})"
    lines.append(now)
    lines.append(f"  {_plain(kind_text(item))}")
    if item.key in editor.SIDE_EFFECTS:
        lines.append(f"  [yellow]{escape(editor.SIDE_EFFECTS[item.key])}[/yellow]")
    return lines


def prompt_text(session: Session, item: editor.Field) -> str:
    """The prompt of a setting: it names only what can be done (``-`` for a key of this file, ``""`` where empty means something)."""
    ways = ["Enter keeps it"]
    if editor.file_value(session.document, item) is not None:
        ways.append("- removes it from this file")
    if editor.empty_allowed(item):
        ways.append('"" sets it empty')
    if item.type == "bool":
        return _plain(f"true or false (t/f; {', '.join(ways)}): ")
    choices = f"choices: {', '.join(item.choices)}; " if item.choices else ""
    return _plain(f"New value ({choices}{', '.join(ways)}): ")


def find(fields: Sequence[editor.Field], text: str) -> List[editor.Field]:
    """The settings whose section title, section, INI key, curated prompt or help contains ``text`` (no case)."""
    wanted = text.strip().lower()
    if not wanted:
        return []
    found = []
    for item in fields:
        label = item.label if item.common else ""
        hay = " ".join((section_title(item.section), setting_name(item), label, item.help)).lower()
        if wanted in hay:
            found.append(item)
    return found


# --- Saving ------------------------------------------------------------------------------------------------------

def save(ctx: "ScriptContext", item: editor.Field, value: Optional[str], document: editor.Document,
         chain: Sequence[Path]) -> Tuple[Optional[editor.Document], str]:
    """
    Write ``item`` to ``document``'s file (None removes it): the one save of the Setup menu.

    Returns the file as now loaded and ``""``, or None and what to tell the person; nothing was written then. The
    log lines are the ones a save has always written; a value that ``hides_value`` hides is ``***`` there.
    """
    path = document.path
    if value is None:
        logged = "removed"
    else:
        logged = "***" if editor.hides_value(item, value) else value
    ctx.logger.info(f"CONFIG_WRITER: Attempting to set [{item.section}] {item.ini_key} = {logged} in {path}")
    try:
        if document.problem:
            raise editor.ConfigEditRefused(document.problem)
        base = "" if document.exists else _base_text(chain)
        saved = editor.save_document(document, editor.one_change(item, document, value), base)
    except editor.ConfigChanged as exc:
        problem, reason = CHANGED_ON_DISK, str(exc)
    except editor.ConfigEditRefused as exc:
        problem, reason = f"Nothing was saved: {exc}", str(exc)
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        problem = f"Could not write the file: {reason}. Nothing was saved."
    else:
        ctx.logger.info("CONFIG_WRITER: Successfully saved configuration.")
        return saved, ""
    ctx.logger.error(f"CONFIG_WRITER: Failed to write to config file {path}: {reason}")
    return None, problem


def apply_now(ctx: "ScriptContext", key: str, spec: Mapping[str, Any], value: Any) -> str:
    """
    Set ``ctx.cfg[key]`` from the text just saved (or from what applies after a removal) and say what took effect.

    Only for a setting a plugin lists, and for ``_ALSO_APPLIED``: no other key has been checked for a safe change
    in a running menu.
    """
    ctx.cfg[key] = coerce_config_value(value, dict(spec), ctx.logger)
    if key == "theme_name":
        from cn_tool.utils.display import set_global_color_scheme

        set_global_color_scheme(ctx)
    return APPLIED if spec.get("immediate", True) else RESTART


# --- The screens -------------------------------------------------------------------------------------------------

class _Screens:
    def __init__(self, ctx: "ScriptContext", session: Session, ask: Ask, pause: Pause,
                 after_save: Callable[[str], None]) -> None:
        self.ctx, self.session, self.ask, self.pause, self.after_save = ctx, session, ask, pause, after_save
        self.notice = ""  # one line for the next prompt: the screen is cleared before it is drawn again

    def _print(self, text: str = "") -> None:
        self.ctx.console.print(text)

    def _answer(self, prompt: str) -> str:
        if self.notice:
            self._print(self.notice)
            self.notice = ""
        return (self.ask(self.ctx, "\n" + prompt) or "").strip()

    def _head(self, title: str) -> None:
        self.ctx.console.clear()
        self._print(f"[bold cyan]--- {_plain(title)} ---[/bold cyan]")

    def sections(self) -> None:
        session = self.session
        while True:
            session.reload()
            self._head("All settings")
            self._print(_plain(editing_line(session.target)))
            for path in _earlier(session.chain):
                self._print(_plain(f"Read first: {path} (a setting here overrides it there)"))
            self._print()
            titles = [section_title(section) for section in session.sections]
            width = max(cell_len(title) for title in titles)
            if session.document.problem:
                self._print(f"[red]{escape(session.document.problem)}[/red]")
                for title in titles:
                    self._print(f"      {_plain(title)}")
                self.pause(self.ctx)
                return
            for number, (section, title) in enumerate(zip(session.sections, titles), start=1):
                items = session.in_section(section)
                here = sum(1 for item in items if editor.file_value(session.document, item) is not None)
                count = f"{len(items)} setting{'' if len(items) == 1 else 's'}"
                count += f", {here} set in this file" if here else ""
                self._print(f"[green]{number:>4}.[/green] {_plain(set_cell_size(title, width))}  {count}")
            self._print("[green]   0.[/green] Back")
            answer = self._answer("Select a section, or type part of a setting's name to find it: ")
            if answer in ("", "0"):
                return
            if answer.isdecimal():
                index = _chosen(answer, len(session.sections))
                if index is not None:
                    self.section(session.sections[index])
                continue
            self.search(answer)

    def section(self, section: str) -> None:
        session = self.session
        while True:
            session.reload()
            items = session.in_section(section)
            self._head(section_title(section))
            for row in section_rows(session, items, [item.ini_key for item in items]):
                self._print(row)
            self._print("[green]  0.[/green] Back")
            answer = self._answer("Select a setting to change, or type part of a name to find it: ")
            if answer in ("", "0"):
                return
            if answer.isdecimal():
                index = _chosen(answer, len(items))
                if index is not None:
                    self.edit(items[index])
                continue
            self.search(answer)

    def search(self, text: str) -> None:
        """A list of matches for ``text``; with none, a line above the caller's own prompt."""
        session = self.session
        text = text[1:].strip() if text.startswith("/") else text
        if not text:
            return
        if not find(session.fields, text):
            self.notice = _plain(f'No setting matches "{text}".')
            return
        while True:
            session.reload()
            found = find(session.fields, text)
            items = found[:MATCH_LIMIT]
            self._head(f'Settings that match "{text}"')
            for row in section_rows(session, items, [setting_name(item) for item in items]):
                self._print(row)
            if len(found) > len(items):
                self._print(f"     {len(found) - len(items)} more: type more of the name.")
            self._print("[green]  0.[/green] Back")
            answer = self._answer("Select a setting to change, or type another name to find: ")
            if answer in ("", "0"):
                return
            if answer.isdecimal():
                index = _chosen(answer, len(items))
                if index is not None:
                    self.edit(items[index])
                continue
            again = answer[1:].strip() if answer.startswith("/") else answer
            if not again:
                continue
            if find(session.fields, again):
                text = again
            else:
                self.notice = _plain(f'No setting matches "{again}".')

    def edit(self, item: editor.Field) -> None:
        """Ask for one setting's value: Enter keeps it, ``-`` removes it, ``""`` sets it empty; anything else is checked."""
        session, console = self.session, self.ctx.console
        session.reload()  # what the file holds now: ConfigChanged then covers only the time the person types
        document = session.document
        if document.problem:
            self.notice = f"[red]{escape(document.problem)}[/red]"
            return
        name = setting_name(item)
        current = editor.file_value(document, item)
        self._print()
        for line in detail_lines(session, item):
            self._print(line)
        prompt = prompt_text(session, item)
        while True:
            answer = (self.ask(self.ctx, prompt) or "").strip()
            if not answer:
                self.notice = "[dim]Not changed.[/dim]"
                return
            if answer == "-" and current is None:
                self.notice = "[dim]Not in this file.[/dim]"
                return
            entered = None if answer == "-" else ("" if answer in ('""', "''") else answer)
            changes, problems = editor.changed_values([item], document, {item.key: entered})
            if problems:
                problem = problems[item.key]
                if entered == "":
                    problem += " (type -)" if current is not None else " (Enter leaves it out of this file)"
                console.print(f"[red]Invalid value[/red]: {_plain(problem)}")
                continue
            break
        if not changes:
            console.print("[dim]Value unchanged.[/dim]")
            self.pause(self.ctx)
            return
        value = changes[(item.section, item.ini_key)]
        saved, problem = save(self.ctx, item, value, document, session.chain)
        if saved is None:
            console.print(f"[red]{escape(problem)}[/red]")
            session.reload()
            self.pause(self.ctx)
            return
        session.keep(saved)
        now, _row, source = value_and_source(session, item)
        if value is None:
            was = "" if editor.hides_value(item, current) else f" (it was {editor.shown_value(item, current) or 'empty'})"
            console.print(_plain(f"Removed from this file{was}. Now: {now} ({source})."))
        elif editor.hides_value(item, value):
            console.print(_plain(f"{name} saved."))
        else:
            console.print(_plain(f"{name} = {value or '(empty)'} saved."))
        note = editor.path_note(item, value)
        if note:
            console.print(f"[yellow]{escape(note)}[/yellow]")
        console.print(f"[green]{self._apply(item, value)}[/green]")
        self.after_save(item.key)
        self.pause(self.ctx)

    def _apply(self, item: editor.Field, value: Optional[str]) -> str:
        if not item.common and item.key not in _ALSO_APPLIED:
            return NEXT_START
        spec = self.session.spec(item.key)
        applied: Any = value
        if value is None:  # removed: the earlier file's value, else the schema's default
            inherited = self.session.inherited.get(item.key)
            applied = inherited[0] if inherited else spec.get("fallback")
        return apply_now(self.ctx, item.key, spec, applied)


def run_all_settings(ctx: "ScriptContext", ask: Ask, pause: Pause, after_save: Callable[[str], None]) -> None:
    """
    "All settings": the sections of the file, a search, and one prompt for a setting.

    ``ask(ctx, prompt)`` reads a line and ``pause(ctx)`` waits for a key; ``after_save(key)`` runs after a save
    that worked (the menu offers its connection test there).
    """
    _Screens(ctx, Session(ctx.cfg), ask, pause, after_save).sections()


def curated_field(key: str, spec: Mapping[str, Any], setting: Mapping[str, Any]) -> Optional[editor.Field]:
    """The ``Field`` of one curated setting, or None for a key that cannot be edited (no section, or a secret)."""
    fields = editor.settings_fields({key: spec}, "", [setting])
    return fields[0] if fields else None
