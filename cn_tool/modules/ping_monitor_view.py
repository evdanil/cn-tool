# modules/ping_monitor_view.py
"""
The Ping Monitor's live frame, below ``frame`` itself: the legend, the fitting of a line to the terminal's width,
and the table view (``v``) with its rows, columns and constants. ``frame`` is public and stays in the home file.

A part of ``cn_tool/modules/ping_monitor.py``, the home: the one namespace that the tests, the web UI and the loader
know. This file holds code moved out of it, and reads every module-level name of the home through the home module
when it runs: ``pm.time.monotonic()``, ``pm.console``, ``pm._clock(…)``, a name defined in this file included. A name
a test replaces on ``ping_monitor`` is then the one this code sees. So this file imports nothing but ``typing`` names
and, in its last line, the home; it uses ``pm.`` inside functions only (either file can be imported first); and the
home imports every definition back, so ``ping_monitor._NAME`` is the object defined here. The rules are held by
``tests/test_modules_ping_monitor_layout.py`` (docs/plans/release-speed.md, section 10.2).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

if TYPE_CHECKING:
    from cn_tool.modules.ping_monitor import Request, Row
    from cn_tool.utils import ping_grid
    from cn_tool.utils import ping_history as ph


_TABLE_NOTE = "Latest ping is ICMP alone: a host can be OK with a closed TCP port."


def _table_legend(table: Sequence[_TableRow], ports: bool, width: int, spare: int) -> List[ping_grid.Line]:
    """The legend under ``v``'s table: the flags that its rows show, those of the hosts folded into ``(+N more)``
    too (the legend's height is known before the table takes the rest of the screen), and, when the request has TCP
    ports, a note on what the ping result is. ``spare`` is the screen's lines for the table and the legend together:
    the note, the least important line, goes first when the table would keep less than its header and one more line
    (``frame`` gives the body one line at least, so a note that crowds it out would push the footer off the screen),
    and with one line only the table shows no columns for it to explain."""
    lines = pm._legend_lines(pm.ping_grid.legend({row.cell for row in table}), width)
    if table and ports:
        note = pm._legend_lines([(pm._TABLE_NOTE, "dim")], width)
        if spare - len(lines) - len(note) >= 2:
            lines += note
    return lines


def _legend_lines(legend: ping_grid.Line, width: int) -> List[ping_grid.Line]:
    """The legend in lines of at most ``width``, filled word by word as Rich wraps a line (a word wider than the
    screen is cut): its height is known before the body takes the rest of the screen, where an estimate from its
    length could fall a line short and push the footer off."""
    if sum(len(chunk) for chunk, _ in legend) <= width:
        return [legend]
    lines: List[ping_grid.Line] = [[]]
    used, gap = 0, ""
    for chunk, style in legend:
        for word in pm.re.findall(r"\s+|\S+", chunk):
            if word.isspace():
                gap += word
                continue
            if used and used + len(gap) + len(word) > width:
                lines.append([])
                used = 0
            if used:
                lines[-1].append((gap, "text"))
                used += len(gap)
            gap = ""
            lines[-1].append((word[:width], style))
            used += len(word[:width])
    return lines


def _fit_parts(parts: Sequence[Tuple[str, int]], width: int) -> str:
    """``parts`` joined with `` · ``, in their order, as many as fit ``width`` terminal cells: taken by rank, the
    highest first, each one kept when the line still fits with it. The highest is always there, cut when it alone is
    too wide."""
    ranked = sorted(range(len(parts)), key=lambda index: -parts[index][1])
    if pm.cell_len(parts[ranked[0]][0]) > width:
        return pm._fit(parts[ranked[0]][0], width)
    kept: Set[int] = set()
    for number in ranked:
        if pm.cell_len(" · ".join(text for index, (text, _) in enumerate(parts) if index in kept | {number})) <= width:
            kept.add(number)
    return " · ".join(text for index, (text, _) in enumerate(parts) if index in kept)


def _fit(text: str, width: int) -> str:
    """One line of the frame, cut to the screen's width with an ellipsis: a line that wrapped would push the grid
    down and off the screen. Measured in terminal cells (a wide character such as 主 takes two), and never cut in
    half: a space stands for the half that does not fit."""
    return text if pm.cell_len(text) <= width else pm.set_cell_size(text, max(width - 1, 0)) + "…"


class _TableRow(NamedTuple):
    host: str
    latest: str  # the ping (ICMP) result; a port's answer is in ``tcp``, never here
    cell: str  # the grid's character for the host: the flag column
    last_seen: Optional[float]
    seen: int
    rounds: int
    tcp: Optional[Mapping[int, str]] = None  # each requested port's state in the round the row shows; absent: unknown


def _table_rows(request: Request, tracker: ph.Tracker, summaries: Sequence[ph.HostSummary], cells: Sequence[str],
                pending: Mapping[int, str], rows: Mapping[str, Row], times: Mapping[str, float]) -> List[_TableRow]:
    """``v``'s rows: the hosts seen so far, with the round in flight laid over the last finished round for the hosts
    it has reached, as the grid does (a host's seen rounds then count of the rounds that reached it). A host's TCP
    states are those of the round the row shows, when the host was seen in it: the history keeps the ports of a seen
    host only, so a host that went silent has none."""
    finished = {summary.index: summary for summary in summaries}
    table: List[_TableRow] = []
    for index in sorted(set(finished) | {index for index, char in pending.items() if char in pm.ph.SEEN}):
        host, summary, char = request.hosts[index], finished.get(index), pending.get(index)
        if char is None:
            table.append(pm._TableRow(host, summary.latest, cells[index], summary.last_seen, summary.seen_rounds,
                                   summary.rounds, summary.tcp))
        elif char in pm.ph.SEEN:
            row = rows.get(host, {})
            when = times[host] if summary is None else max(times[host], summary.last_seen)  # as the tracker holds it
            table.append(pm._TableRow(host, str(row.get("Result", "")), cells[index], when,
                                   (summary.seen_rounds if summary else 0) + 1, tracker.rounds + 1,
                                   {port: str(row.get(f"TCP {port}", "")) for port in request.ports}))
        else:
            table.append(pm._TableRow(host, pm.ph.result_text(char), cells[index], summary.last_seen, summary.seen_rounds,
                                   tracker.rounds + 1))
    return table


_GAP = "  "
_FLAG_WIDTH = len("Flag")
_LATEST_WIDTH = len("OK (1/2 replies)")  # the longest ping result
_HOST_LEAST = 16  # cells: a host name is cut to this before a column is dropped (an IPv4 address is never cut)
_HOST_FLOOR = 8  # ... and to this when even the flag and the ping result leave no more
_FIXED = len(_GAP) + _FLAG_WIDTH + len(_GAP) + _LATEST_WIDTH  # what the host, the flag and the result need besides the host


class _Column(NamedTuple):
    header: str
    width: int  # cells, as wide as the header and every row's text
    text: Callable[[_TableRow], str]


def _table_columns(table: Sequence[_TableRow], ports: Sequence[int]) -> Tuple[List[_Column], List[_Column]]:
    """The columns after the ping result, in the order shown, and the same columns in the order a screen too narrow
    for them drops them: the time of the last sighting first (the widest, and the change lines already tell when a
    host went), then how often the host was seen, then the ports from the last. The host, its flag and its ping
    result are never dropped."""

    def column(header: str, text: Callable[[_TableRow], str]) -> _Column:
        return pm._Column(header, max([len(header), *(len(text(row)) for row in table)]), text)

    tcp = [column(f"TCP {port}", lambda row, port=port: (row.tcp or {}).get(port, "")) for port in ports]
    last_seen = column("Last seen", lambda row: pm._when(row.last_seen))
    seen = column("Seen", lambda row: f"{row.seen} of {row.rounds}")
    return [*tcp, last_seen, seen], [last_seen, seen, *reversed(tcp)]


def _flag_style(row: _TableRow) -> str:
    """The style of a row's flag and ping result: the grid's for its character, and the warning colour for a partial
    reply, as in the grid."""
    if row.cell == "!" and pm.ph.partial_reply({"Result": row.latest}):
        return "warning"
    return pm.ping_grid.STYLES.get(row.cell, "text")


def _cells_line(cells: Sequence[Tuple[str, int, str]]) -> ping_grid.Line:
    """``cells`` (text, width in cells, style) side by side: each but the last cut or padded to its width, with a
    gap after it."""
    last = len(cells) - 1
    return [(text if number == last else pm.set_cell_size(text, width) + pm._GAP, style)
            for number, (text, width, style) in enumerate(cells)]


def _table_lines(table: Sequence[_TableRow], room: int, width: int, ports: Sequence[int] = ()) -> List[ping_grid.Line]:
    """``v``: the hosts seen so far, one line each, as many as fit, then ``(+N more)``: the host, its flag (the
    grid's character, which the legend explains), the ping result, a column for each of ``ports``, the time of the
    last sighting and how often the host was seen. A screen too narrow for all of them loses columns in the order of
    ``_table_columns``, and then a long name its tail; no line is wider than the screen (a wrapped line would push
    the footer off it)."""
    if not table:
        return [pm._clip([("No host seen yet.", "dim")], width)]
    if room < 2:  # no room for the header and a row
        return pm._crop([[(f"{row.cell} ", pm._flag_style(row)), (row.host, "label")] for row in table], room, width)
    columns, droppable = pm._table_columns(table, ports)
    host_cells = max(pm.cell_len(row.host) for row in table)
    for dropped in droppable:
        if min(host_cells, pm._HOST_LEAST) + pm._FIXED + sum(len(pm._GAP) + column.width for column in columns) <= width:
            break
        columns.remove(dropped)
    host_width = min(host_cells, max(width - pm._FIXED - sum(len(pm._GAP) + column.width for column in columns), pm._HOST_FLOOR))
    lines: List[ping_grid.Line] = [pm._cells_line([
        ("Host", host_width, "header"), ("Flag", pm._FLAG_WIDTH, "header"), ("Latest ping", pm._LATEST_WIDTH, "header"),
        *((column.header, column.width, "header") for column in columns),
    ])]
    room = max(room - 1, 1)
    shown = table if len(table) <= room else table[:room - 1]
    for row in shown:
        style = pm._flag_style(row)
        lines.append(pm._cells_line([
            (pm._fit(row.host, host_width), host_width, "label"), (row.cell, pm._FLAG_WIDTH, style),
            (row.latest, pm._LATEST_WIDTH, style), *((column.text(row), column.width, "text") for column in columns),
        ]))
    if len(shown) < len(table):
        lines.append([(f"(+{len(table) - len(shown)} more)", "dim")])
    return [pm._clip(line, width) for line in lines]


def _crop(lines: Sequence[ping_grid.Line], room: int, width: int) -> List[ping_grid.Line]:
    """As many of ``lines`` as fit ``room``, the last of them then ``(+N more)``, each cut to ``width``: a frame
    taller or wider than the screen would push the footer, with its keys, off it."""
    if len(lines) > room:
        kept = max(room - 1, 0)
        lines = [*lines[:kept], [(f"(+{len(lines) - kept} more)", "dim")]]
    return [pm._clip(line, width) for line in lines]


def _clip(line: ping_grid.Line, width: int) -> ping_grid.Line:
    """``line`` cut to ``width`` terminal cells, an ellipsis where it is cut."""
    clipped: ping_grid.Line = []
    for text, style in line:
        room = width - sum(pm.cell_len(chunk) for chunk, _ in clipped)
        if pm.cell_len(text) > room:
            if room > 0:
                clipped.append((pm._fit(text, room), style))
            break
        clipped.append((text, style))
    return clipped


from cn_tool.modules import ping_monitor as pm  # noqa: E402  (last: the home imports this file while it is itself imported)
