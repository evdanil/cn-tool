"""One page of the Monitor's latest complete round (``monitor_live_page``), as a pure function.

``page`` is the body of ``MonitorLiveCache.page``, moved out of ``worker.py`` as it was (R4-08d): the worker hands it
the round's rows and what it knows of the run, and without ``query['names']`` the answer is the one of before, byte for
byte (``tests/test_webui_monitor_live_rows.py`` holds the old function beside it).

With ``query['names']`` ("Add Infoblox names" is ticked in the tab that asks; addendum
``docs/plans/webui-r4-08cd-pages.md`` 1.6, 4.3) and the session's ``names_lookup.NamesCache``: each row gains ``name``
and ``description`` (``names_text.cells`` of the entry of the row's canonical address), the quick filter and the sort
cover the two columns, and the answer gains ``names``: what is known over the whole round. Nothing here asks
Infoblox: the cache is read, and read once for a round and a state of the cache (``joined``), not for each page.

No NiceGUI, no pipe.
"""
from . import names_lookup, names_text

NAME_FIELDS = ('name', 'description')  # the two columns a query with ``names`` adds: filtered and sorted as the others


def joined(rows, run_id, revision, names, memo):
    """What ``names`` knows of the round ``rows``: ``{'cells': address text -> (name, description), 'counts':
    {addresses, known, described, pending, oldest, version}}``, the counts over the distinct canonical addresses of the
    round and ``version`` the state of the cache they were joined with (``NamesCache.changes``): an export of several
    pages refuses pages of two versions, as it refuses pages of two rounds.

    ``memo`` is the caller's (a dict it keeps for its Monitor): the answer is computed again only for another run,
    another round or a cache that changed (``NamesCache.changes``), and the canonical form of an address text is
    kept for the run. ``names`` None (no cache) knows nothing."""
    version = names.changes if names is not None else 0  # read before the cache: a change meanwhile is a newer version
    key = (run_id, revision, names, version)
    previous = memo.get('key')
    if previous and previous[0] == run_id:
        previous_version = memo['counts']['version']
        version = (previous_version + version - previous[3] if previous[2] is names
                   else previous_version + 1)
    if memo.get('key') != key:
        canon = memo['canon'] if memo.get('run') == run_id else {}
        for row in rows:
            if row[1] not in canon:
                canon[row[1]] = names_lookup.canonical(row[1])
        addresses = list(dict.fromkeys(address for row in rows if (address := canon[row[1]]) is not None))
        entries = names.view(addresses) if names is not None else {}
        worded = {address: names_text.cells(entry) for address, entry in entries.items()}
        cells = {}
        for row in rows:
            found = worded.get(canon[row[1]])
            cells[row[1]] = (found['name'], found['description']) if found else ('', '')
        found = names_text.counts(addresses, entries)
        memo.update(key=key, run=run_id, canon=canon, cells=cells, counts=dict(
            addresses=found.total, known=found.known, described=found.described, pending=found.pending,
            oldest=found.oldest, version=version))
    return memo


def page(rows, job_id, run_id, revision, query, names=None, memo=None):
    """The answer to the ``monitor_live_page`` query ``query`` for the round ``rows`` (``(host, address, result,
    ((port, result), ...))`` each) of the run ``run_id`` of job ``job_id`` at ``revision``."""
    result = {key: query[key] for key in ('job_id', 'run_id', 'revision', 'offset', 'query_id')}
    result.update(rows=[], next_offset=None, current_revision=revision)
    if query['job_id'] != job_id or query['run_id'] != run_id:
        result['status'] = 'unavailable'
    elif query['revision'] != revision:
        result['status'] = 'expired'
    elif revision == 0:
        result['status'] = 'not_ready'
    else:
        result['status'] = 'ready'
        cells = None  # with names: ``cells(row)`` is the row's (name, description)
        if query.get('names'):
            found = joined(rows, run_id, revision, names, {} if memo is None else memo)
            cells, result['names'] = (lambda row: found['cells'][row[1]]), dict(found['counts'])
        if 'group' in query:
            from collections import Counter
            from cn_tool.utils.ping_history import ANY_FIELD, filter_matches, observation
            from .protocol import LIVE_FILTERS
            filters = LIVE_FILTERS + NAME_FIELDS if cells else LIVE_FILTERS  # the columns this query's table shows
            def group(row):
                host, address, value, tcp = row
                values = {'Result': value, **{f'TCP {port}': text for port, text in tcp}}
                flag = observation(values, [port for port, _ in tcp])
                if flag in '!RT':
                    return 'answered'
                if value in ('unknown', 'not run'):
                    if any(text in ('error', 'unreachable') for _, text in tcp):
                        return 'problem'
                    if any(text == 'timeout' for _, text in tcp):
                        return 'no_response'
                    return 'other'
                if flag != '.':
                    return 'problem'
                return 'no_response' if value == 'NO RESPONSE' else 'other'
            counts = Counter(group(row) for row in rows)
            result['counts'] = {key: counts[key] for key in ('answered', 'no_response', 'problem', 'other')}
            selected = query['group']
            if selected != 'all':
                rows = tuple(row for row in rows if group(row) == selected)
            field, pattern = query.get('filter_field', 'host'), query.get('filter_text', '').casefold()
            if pattern:  # 'any': every column the table shows
                def filter_value(row, name):
                    if name in NAME_FIELDS:
                        return cells(row)[NAME_FIELDS.index(name)]
                    return {'host': row[0] or 'Unknown', 'address': row[1] or 'Unknown',
                            'result': row[2] or 'Unknown',
                            'tcp': ', '.join(f'{port}: {text}' for port, text in row[3]) or 'Not checked'}[name]
                fields = filters if field == ANY_FIELD else (field,)
                if query.get('filter_exact'):  # the whole shown text, not a part of it: 10.20.30.1 is one host
                    rows = tuple(row for row in rows if any(pattern == filter_value(row, name).casefold() for name in fields))
                else:
                    rows = tuple(row for row in rows if filter_matches(field, pattern, lambda name, row=row: filter_value(row, name), filters))
            sort = query['sort']
            if sort in NAME_FIELDS:  # text without case, rows without a value last, as the other columns
                at = NAME_FIELDS.index(sort)
                present = [row for row in rows if cells and cells(row)[at]]
                missing = [row for row in rows if not (cells and cells(row)[at])]
                rows = sorted(present, key=lambda row: cells(row)[at].casefold(), reverse=query['descending']) + missing
            elif sort:
                import ipaddress
                def key(row):
                    value = {'host': row[0], 'address': row[1], 'result': row[2],
                             'tcp': ', '.join(f'{port}: {text}' for port, text in row[3])}[sort]
                    if sort in ('host', 'address'):
                        try:
                            address = ipaddress.ip_address(value)
                            return (0, address.version, int(address))
                        except ValueError:
                            pass
                    return (1, value.casefold())
                present = [row for row in rows if row[{'host': 0, 'address': 1, 'result': 2, 'tcp': 3}[sort]]]
                missing = [row for row in rows if not row[{'host': 0, 'address': 1, 'result': 2, 'tcp': 3}[sort]]]
                rows = sorted(present, key=key, reverse=query['descending']) + missing
            result['total'] = len(rows)
        start = query['offset']
        end = min(start + query['limit'], len(rows))
        result['rows'] = [dict(host=host, address=address, result=value,
                               tcp=[dict(port=port, result=text) for port, text in tcp])
                          for host, address, value, tcp in rows[start:end]]
        if cells:
            for shown, row in zip(result['rows'], rows[start:end]):
                shown['name'], shown['description'] = cells(row)
        result['next_offset'] = end if end < len(rows) else None
    return result
