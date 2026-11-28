"""
The Infoblox comments of addresses and networks, fetched in a bounded way.

A comment lives on the object that uses an address (a fixed address or reservation, a host record, an A, AAAA
or PTR record), not on the address. An ``ipv4address`` / ``ipv6address`` answer names those objects in
``objects`` (their refs), and this module reads the comment of each: ``GET <ref>?_return_fields=comment``.

Bounds: only refs whose object type has a comment are requested (``COMMENTED_OBJECTS``), at most
``MAX_OBJECTS_PER_ADDRESS`` for one key, each distinct ref once for a call, and never more than
``max_requests`` when the caller sets it. The requests run on one pool sized by ``[api] max_workers``
(``bound_infoblox_workers``), and under an ``OperationControl`` they stop being scheduled once Stop is set.

On a grid at WAPI v2.13.1 or newer the ``ipv4address`` answer has a ``comment`` of its own, which is the comment
of the object at the address when there is exactly one (``ADDRESS_COMMENT_SINCE``, ``with_address_comment``,
``sole_commented_ref``): such an address needs no read. IPv6 and every older endpoint read the objects.

Nothing here imports a module or the web UI: ``cn ip`` and the Ping and Monitor lookups share it.
See ``docs/plans/issue-232-infoblox-comments.md``.
"""
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Hashable, Iterable, List, Mapping, Optional, Sequence, Tuple, TypeVar

from urllib.parse import quote

from cn_tool.core.operation import OperationControl, controlled_map
from cn_tool.utils import api
from cn_tool.utils.network_views import scope_dns, scope_network, scoped_uris

Key = TypeVar("Key", bound=Hashable)
RequestFn = Callable[..., Any]

#: The object types (the part of a ref before its first ``/``) that have a ``comment``, in the order their
#: comments are shown. A lease, a host address (``record:host_ipv4addr``) and anything unknown is never requested.
COMMENTED_OBJECTS: Tuple[str, ...] = (
    "fixedaddress", "ipv6fixedaddress", "record:host", "record:a", "record:aaaa", "record:ptr",
)
#: The address of a host record as its own object. It has no comment; its host record has, and the ref names it
#: (``record:host_ipv4addr/<id>:<address>/<host name>/<DNS view>``), so the host is read by name and view. Whether a
#: grid lists the host or this object in ``objects`` was not confirmed (design note, section 8): both are read.
HOST_ADDRESS_OBJECTS: Tuple[str, ...] = ("record:host_ipv4addr", "record:host_ipv6addr")
HOST_BY_NAME_URI = "record:host?name={name}&_return_fields=comment"
#: What a warning calls the objects of a type whose comments the account may not read.
OBJECT_LABELS: Dict[str, str] = {
    "fixedaddress": "fixed addresses", "ipv6fixedaddress": "IPv6 fixed addresses", "record:host": "host records",
    "record:a": "A records", "record:aaaa": "AAAA records", "record:ptr": "PTR records", "network": "networks",
}
#: The most objects whose comment is read for one key (one address in one network view).
MAX_OBJECTS_PER_ADDRESS = 4
#: So many requests of one stage failing one after the other (a timeout, a 5xx; not a refusal of permission) end
#: the stage: comments are an extra, and a grid that stopped answering must not hold the lookup for every object.
FAILURE_CUTOFF = 8
CUT_OFF = "Infoblox stopped answering; the remaining comments were not read."
#: The HTTP statuses of a batch that say the ``request`` object itself is not there for this account: remembered
#: for the process, by endpoint and account, so a later lookup does not ask again. A 400 is remembered only when
#: its text says so (``_REQUEST_UNKNOWN``): a grid answers 400 to a batch for one bad entry too, which says
#: nothing about batches. A timeout or a 5xx is not remembered.
BATCH_REFUSALS = frozenset({403, 404, 405})
_REQUEST_UNKNOWN = re.compile(
    r"(?i)\b(unknown|unsupported|not allowed|not supported|not permitted)\b[^.]*\brequest\b"
    r"|\brequest\b[^.]*\b(unknown|unsupported|not allowed|not supported|not permitted)\b"
)
#: The grid's 400 for a batch with one entry it cannot answer (measured at WAPI v2.10): the whole batch fails and
#: the text names the ref, ``Invalid reference: fixedaddress/ZG5z...:0.0.0.0/default``.
_INVALID_REFERENCE = re.compile(r"Invalid reference:\s*(\S+)")
_BATCH_REFUSED: set = set()
#: Whether the object comments of a call are first asked for in batches (one POST to the WAPI ``request`` object
#: for up to ``api.WAPI_BATCH_SIZE`` objects) and only then, for whatever a batch did not answer, one by one.
#: Measured on a grid at WAPI v2.10 (design note, section 1): a batch of reads by ref is answered 201 with the
#: objects in order, and one bad entry fails the whole batch. This is the one switch.
BATCH_OBJECT_COMMENTS = True
#: A batch is tried only when it replaces at least this many requests.
BATCH_MIN_OBJECTS = 2
COMMENT_SEPARATOR = "; "
COMMENT_FIELDS = "_return_fields=comment"
OBJECTS_URI = "ipv4address?ip_address={ip}&_return_fields=objects,network_view"
OBJECTS_URI_V6 = "ipv6address?ip_address={ip}&_return_fields=objects,network_view"
#: The first WAPI version whose ``ipv4address`` is known to have a ``comment``: measured on a lab grid, its
#: ``?_schema`` lists none at v2.10 and lists one at v2.13.1 (design note, section 3a); v2.11 to v2.13 were not
#: checked. A grid answers 400 to the whole request for a field its version lacks, so the field is asked for only
#: when ``[api] endpoint`` names this version or a newer: a version below it only costs the object reads.
ADDRESS_COMMENT_SINCE: Tuple[int, ...] = (2, 13, 1)
#: The version at the end of ``[api] endpoint``: ``https://gm.example.com/wapi/v2.13.1/``, with or without the slash.
_WAPI_VERSION = re.compile(r"(?i)/wapi/v(\d+(?:\.\d+)*)/*$")
_RETURN_FIELDS = re.compile(r"_return_fields=[^&]*")
NETWORK_COMMENT_URI = "network?network={cidr}&_return_fields=network,comment,network_view"
NETWORK_COMMENT_URI_V6 = "ipv6network?network={cidr}&_return_fields=network,comment,network_view"


@dataclass
class Comments:
    """What a fetch found. A key with no comment is in none of the three."""

    comments: Dict[Any, str] = field(default_factory=dict)   # key -> the joined comment
    failures: Dict[Any, str] = field(default_factory=dict)   # key -> why a request for it failed (the first failure)
    skipped: List[Any] = field(default_factory=list)         # keys left out by ``max_requests``, in input order
    requests: int = 0                                        # requests sent
    # ``OBJECT_LABELS`` of the object types whose comment the account may not read (a 401 or 403 to the read):
    # no failure of a key, its cell is empty; the caller says it once.
    unreadable: List[str] = field(default_factory=list)
    # For a caller that joins the comments with others of its own (``join_comments``): the texts read for each
    # key, in order and not yet joined, and the number of its objects the cap left unread.
    parts: Dict[Any, List[str]] = field(default_factory=dict)
    left_out: Dict[Any, int] = field(default_factory=dict)


def wapi_version(endpoint: Any) -> Optional[Tuple[int, ...]]:
    """
    The WAPI version an endpoint names, as numbers: ``(2, 13, 1)`` of ``https://gm/wapi/v2.13.1/`` (the trailing
    slash is optional). None when the text does not end in ``/wapi/v<numbers>``. Tuples compare as versions do:
    ``(2, 9) < (2, 10) < (2, 13) < (2, 13, 1)``.
    """
    found = _WAPI_VERSION.search(str(endpoint or "").strip())
    return tuple(int(part) for part in found.group(1).split(".")) if found else None


def address_has_comment(ctx: Any) -> bool:
    """
    Whether the ``ipv4address`` of this grid has a ``comment``: ``[api] endpoint`` names WAPI v2.13.1 or newer
    (``ADDRESS_COMMENT_SINCE``). No request is sent for it; an endpoint whose version cannot be read says no.
    """
    cfg = getattr(ctx, "cfg", None) or {}
    version = wapi_version(cfg.get("api_endpoint"))
    return version is not None and version >= ADDRESS_COMMENT_SINCE


def with_address_comment(ctx: Any, uri: str) -> str:
    """
    ``uri`` with ``comment`` added to its ``_return_fields`` when it is an ``ipv4address`` request and the grid
    has the field (``address_has_comment``); otherwise ``uri`` as it is, byte for byte. Never an ``ipv6address``
    request: its ``comment`` was not measured.
    """
    if not uri.startswith("ipv4address?") or not address_has_comment(ctx):
        return uri
    return _RETURN_FIELDS.sub(
        lambda fields: fields.group(0) if "comment" in fields.group(0).split("=", 1)[1].split(",") else f"{fields.group(0)},comment",
        uri, count=1,
    )


def ref_type(ref: str) -> str:
    """The object type of a ref: ``record:host`` of ``record:host/ZG5z...:name/view``."""
    return str(ref).split("/", 1)[0]


def ref_identity(ref: Any) -> Tuple[str, str]:
    """What tells two objects apart: the type and the opaque id (the part of the ref between ``/`` and ``:``)."""
    kind, _, rest = str(ref).partition("/")
    return kind, rest.split(":", 1)[0]


def host_of_address_ref(ref: str) -> Optional[Tuple[str, str]]:
    """``(host name, DNS view)`` of a ``record:host_ipv4addr`` / ``record:host_ipv6addr`` ref, None when it names none."""
    kind, _, rest = str(ref).partition("/")
    parts = rest.partition(":")[2].split("/")
    if kind not in HOST_ADDRESS_OBJECTS or len(parts) < 2 or not parts[1]:
        return None
    return parts[1], parts[2] if len(parts) > 2 else ""


def _comment_type(ref: str) -> str:
    """The commented type a ref is read as ("" when it is not read): a host address is read as its host record."""
    kind = ref_type(ref)
    if kind in COMMENTED_OBJECTS:
        return kind
    return "record:host" if host_of_address_ref(ref) else ""


def read_uri(ref: str) -> str:
    """The GET that reads the comment behind ``ref``: by ref, or for a host address its host by name and DNS view."""
    host = host_of_address_ref(ref)
    if host is None:
        return f"{ref}?{COMMENT_FIELDS}"
    return scope_dns(HOST_BY_NAME_URI.format(name=quote(host[0], safe="")), host[1])


def commented_refs(objects: Any, limit: int = MAX_OBJECTS_PER_ADDRESS) -> Tuple[List[str], int]:
    """
    The refs of ``objects`` (the ``objects`` field of an address answer) whose comment is worth a request: those
    of a type in ``COMMENTED_OBJECTS`` and the host addresses that name their host, each once, in that type
    order (a host address with the host records; then as listed), at most ``limit``.
    Returns them with the number of commentable refs the limit left out. Anything that is not a list of
    strings gives ``([], 0)``.
    """
    if not isinstance(objects, (list, tuple)):
        return [], 0
    refs = list(dict.fromkeys(ref for ref in objects if isinstance(ref, str) and _comment_type(ref)))
    refs.sort(key=lambda ref: COMMENTED_OBJECTS.index(_comment_type(ref)))  # stable: the listed order within a type
    return refs[:limit], max(0, len(refs) - limit)


def sole_commented_ref(objects: Any) -> Optional[str]:
    """
    The one object of an address when ``objects`` (the whole ``objects`` field of its answer) names exactly one
    and that one has a comment (a type in ``COMMENTED_OBJECTS``, or a host address that names its host); else
    None. For such an address the ``comment`` of an ``ipv4address`` answer at WAPI v2.13.1 or newer is that
    object's comment. With several objects the field holds the comment of one of them only (measured), so those
    are read; a lease alone has no comment to read either way.
    """
    if not isinstance(objects, (list, tuple)) or len(objects) != 1:
        return None
    ref = objects[0]
    return ref if isinstance(ref, str) and _comment_type(ref) else None


def join_comments(texts: Iterable[Any], left_out: int = 0) -> str:
    """
    The comments as one cell: each distinct non-empty text once, in order. ``left_out`` objects that were not
    read end it with `` (+N more)``; when none of the objects read has a comment the cell says that, so it is
    never a bare count: ``(no comment; N more not read)``.
    """
    joined = COMMENT_SEPARATOR.join(dict.fromkeys(text.strip() for text in texts if isinstance(text, str) and text.strip()))
    if not left_out:
        return joined
    return f"{joined} (+{left_out} more)" if joined else f"(no comment; {left_out} more not read)"


def _items(result: Any) -> List[Dict[str, Any]]:
    """The records of an answer: a list, or the one object a request by ref returns (a fake may carry only bytes)."""
    items = getattr(result, "items", None)
    if isinstance(items, list) and items:
        return [item for item in items if isinstance(item, dict)]
    try:
        return api._normalize_items(json.loads(getattr(result, "content", None) or b"null"))
    except (TypeError, ValueError):
        return []


def _denied(result: Any) -> bool:
    """True for a 401 or 403: the account may not read this, which is no failure of the grid."""
    return getattr(result, "status_code", 0) in (401, 403) or getattr(result, "status", "") == "auth_error"


def _failure(result: Any) -> str:
    """
    Why an answer is a failure: "" for a hit, for a miss (a 404 says the object is gone, which is no comment)
    and for a refusal of permission (``_denied``, which the caller reports once by object type).
    """
    if getattr(result, "ok", False) or not getattr(result, "failed", False) or _denied(result):
        return ""
    try:
        return api.describe_infoblox_failure(result)
    except Exception:  # a result that is not an InfobloxResult
        return "Infoblox request failed."


def _send_all(ctx: Any, uris: Sequence[str], request_fn: Optional[RequestFn],
              control: Optional[OperationControl]) -> Tuple[Dict[str, Any], bool]:
    """
    ``(answers, cut)``: the answer of each distinct URI that was sent, and whether the stage was cut off.
    Without ``control`` every one is sent; with it, the ones scheduled before Stop. One pool, at most ``[api]
    max_workers`` threads; one request needs none. After ``FAILURE_CUTOFF`` failures in a row (``_failure``:
    not a miss, not a refusal of permission) nothing more is sent: a URI without an answer was not asked.
    """
    send = api.request_result if request_fn is None else request_fn  # looked up at call time
    uris = list(dict.fromkeys(uris))
    if not uris:
        return {}, False
    lock, failed_in_a_row = threading.Lock(), [0]

    def fetch(uri: str) -> Any:
        if failed_in_a_row[0] >= FAILURE_CUTOFF:
            return None
        answer = send(ctx, uri, ensure_auth=False)
        with lock:
            failed_in_a_row[0] = failed_in_a_row[0] + 1 if _failure(answer) else 0
        return answer

    workers = api.bound_infoblox_workers(ctx, len(uris))
    if control is not None:
        answers = dict(controlled_map(fetch, uris, control, workers))
    elif len(uris) == 1:
        answers = {uris[0]: fetch(uris[0])}
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {uri: pool.submit(fetch, uri) for uri in uris}
            answers = {uri: future.result() for uri, future in futures.items()}
    return {uri: answer for uri, answer in answers.items() if answer is not None}, failed_in_a_row[0] >= FAILURE_CUTOFF


def _batch_record(entry: Any) -> Optional[Dict[str, Any]]:
    """
    The one record of a batch entry's answer, or None when it is not one. A grid answers a read by ref with the
    object itself (measured at WAPI v2.10); a list of one object (the shape of a search) and the documents'
    ``{"result": ...}`` around either are read too. An empty list, an error text and anything else is no answer.
    """
    if isinstance(entry, dict) and "result" in entry and "_ref" not in entry:
        entry = entry["result"]
    if isinstance(entry, list):
        entry = entry[0] if len(entry) == 1 else None
    return entry if isinstance(entry, dict) and "_ref" in entry else None


def _refusal_text(result: Any) -> str:
    """The grid's own words for a refused batch ("" when it gave none)."""
    return api._wapi_error_text(getattr(result, "content", None) or b"")


def _invalid_ref(result: Any, chunk: Sequence[str]) -> Optional[str]:
    """The ref of ``chunk`` that a 400 names as an invalid reference, None for any other answer."""
    if getattr(result, "status_code", 0) != 400:
        return None
    named = _INVALID_REFERENCE.search(_refusal_text(result))
    if not named:
        return None
    return next((ref for ref in chunk if ref == named.group(1) or ref_identity(ref) == ref_identity(named.group(1))), None)


def _request_unavailable(result: Any) -> bool:
    """Whether a refused batch says the ``request`` object is not there for this account (see ``BATCH_REFUSALS``)."""
    code = getattr(result, "status_code", 0)
    return code in BATCH_REFUSALS or (code == 400 and bool(_REQUEST_UNKNOWN.search(_refusal_text(result))))


def _batch_key(ctx: Any) -> Tuple[str, str]:
    """Whose refusal of a batch is remembered: the endpoint and the account that asked."""
    cfg = getattr(ctx, "cfg", None) or {}
    account = api._infoblox_account(ctx)
    return str(cfg.get("api_endpoint") or "").strip().rstrip("/"), account.username if account else str(getattr(ctx, "username", "") or "")


def batches_refused(ctx: Any) -> bool:
    """Whether this endpoint refused a batch of this account earlier in the process (``BATCH_REFUSALS``)."""
    return _batch_key(ctx) in _BATCH_REFUSED


def _whole(result: Any, count: int) -> bool:
    """Whether a batch was answered whole: ``ok`` with one answer for each of its ``count`` reads."""
    answers = getattr(result, "items", None)
    return bool(getattr(result, "ok", False)) and isinstance(answers, list) and len(answers) == count


def _read_in_batches(ctx: Any, refs: Sequence[str], batch_fn: Optional[RequestFn],
                     control: Optional[OperationControl]) -> Tuple[Dict[str, str], int]:
    """
    The comments of ``refs`` that batches answered (ref -> comment, "" for an object without one) and the
    number of batches sent. A ref is absent when its batch was not answered or its entry was not its record:
    the caller reads those one by one. Batches go one after the other; Stop is checked between them.

    One entry the grid cannot answer fails its whole batch with a 400 that names the ref ("Invalid reference").
    That object is gone, which is an empty comment as a 404 to its own read would be: it is taken out and the
    rest of the batch is asked once more. If that fails too, the refs of this batch are left to single reads
    and the next batch is still tried.

    A batch refused because the ``request`` object is not there for this account (``_request_unavailable``)
    ends the batching and is remembered for the process; any other failure (a timeout, a server error, a
    short answer) ends the batching of this call only.
    """
    send = api.request_batch if batch_fn is None else batch_fn
    read: Dict[str, str] = {}
    sent = 0

    def ask(chunk: List[str]) -> Any:
        nonlocal sent
        sent += 1
        try:
            return send(ctx, [(ref, "comment") for ref in chunk])
        except Exception:  # anything a batch does wrong is a reason to read one by one, never the lookup's failure
            return None

    for start in range(0, len(refs), api.WAPI_BATCH_SIZE):
        if control is not None and control.stop.is_set():
            break
        chunk = list(refs[start:start + api.WAPI_BATCH_SIZE])
        result = ask(chunk)
        gone = _invalid_ref(result, chunk)
        if gone is not None:
            read[gone] = ""
            chunk = [ref for ref in chunk if ref != gone]
            if not chunk:
                continue
            result = ask(chunk)
            if not _whole(result, len(chunk)):
                if _invalid_ref(result, chunk) is None and _request_unavailable(result):
                    _BATCH_REFUSED.add(_batch_key(ctx))
                    break
                continue  # this batch goes to single reads; the next one is still tried
        elif not _whole(result, len(chunk)):
            if result is not None and not getattr(result, "ok", False) and _request_unavailable(result):
                _BATCH_REFUSED.add(_batch_key(ctx))
            break
        for ref, entry in zip(chunk, result.items):  # an entry's answer is at the entry's position
            record = _batch_record(entry)
            # The record must name this object: the same type and the same opaque id. No ``comment`` key is no comment.
            if record is not None and ref_identity(record["_ref"]) == ref_identity(ref):
                comment = record.get("comment")
                read[ref] = comment if isinstance(comment, str) else ""
    return read, sent


def fetch_object_comments(
    ctx: Any,
    objects_by_key: Mapping[Key, Sequence[str]],
    *,
    request_fn: Optional[RequestFn] = None,
    control: Optional[OperationControl] = None,
    max_requests: Optional[int] = None,
    batch_fn: Optional[RequestFn] = None,
    own_comments: Optional[Mapping[Key, Any]] = None,
) -> Comments:
    """
    The comments of the objects at each key. ``objects_by_key`` maps anything hashable (an address, an
    ``(address, view)`` pair) to the ``objects`` refs of its ``ipv4address`` / ``ipv6address`` answer.

    Sends one read for each distinct commentable ref (``commented_refs``; ``read_uri``: ``GET
    <ref>?_return_fields=comment``, or the host by name for a host address), so at most
    ``MAX_OBJECTS_PER_ADDRESS`` for a key and none for a key without such an object. With
    ``max_requests`` no more than that many are sent: keys are served in order, and a key whose refs no longer
    fit is in ``skipped`` with no comment. ``request_fn`` is the caller's own ``request_result``
    (None: ``utils.api.request_result``); ``control`` makes the fetch stoppable.

    A failed request leaves its text out and names the key in ``failures``; the key keeps the comments that
    were read. A read the account has no permission for (401, 403) is no failure: its text is left out and
    the object type is named once in ``unreadable``. After ``FAILURE_CUTOFF`` failures in a row the rest is
    not asked and every key that lost a read has ``CUT_OFF`` as its failure.

    With ``BATCH_OBJECT_COMMENTS`` on and at least ``BATCH_MIN_OBJECTS`` refs, the refs are first asked for in
    batches (``batch_fn``, None: ``utils.api.request_batch``); what no batch answered is read one by one as
    above, so a grid without batches gives the same result for one request more, and is not asked for a
    batch again in this process (``batches_refused``). ``max_requests`` still counts objects, so it bounds
    both paths. A host address is never in a batch: a batch holds reads by ref only.

    ``own_comments`` saves reads on a grid at WAPI v2.13.1 or newer. It holds the keys whose IPv4 address answer
    was asked for its own ``comment`` (``with_address_comment``), each with that field (None or "" when the
    answer has none: the grid leaves an empty field out). A key in it whose ``objects`` is exactly one
    commentable object (``sole_commented_ref``; the caller passes the whole ``objects`` of the answer) takes
    that text as its comment, the very cell the read of the object would have given, and no request is sent
    for it; it does not count against ``max_requests``. Every other key is read as above.
    """
    found = Comments()
    plan: Dict[Any, Tuple[List[str], int]] = {}
    wanted: Dict[str, None] = {}
    own: Dict[Any, Any] = {}
    for key, objects in objects_by_key.items():
        refs, left_out = commented_refs(objects)
        if not refs:
            continue
        if own_comments is not None and key in own_comments and sole_commented_ref(objects) is not None:
            own[key] = own_comments[key]
            plan[key] = ([], 0)
            continue
        new = [ref for ref in refs if ref not in wanted]
        if max_requests is not None and len(wanted) + len(new) > max_requests:
            found.skipped.append(key)
            continue
        wanted.update(dict.fromkeys(new))
        plan[key] = (refs, left_out)

    batched: Dict[str, str] = {}
    by_ref = [ref for ref in wanted if host_of_address_ref(ref) is None]
    if BATCH_OBJECT_COMMENTS and len(by_ref) >= BATCH_MIN_OBJECTS and not batches_refused(ctx):
        batched, found.requests = _read_in_batches(ctx, by_ref, batch_fn, control)
    uris = {ref: read_uri(ref) for ref in wanted if ref not in batched}
    answers, cut = _send_all(ctx, list(uris.values()), request_fn, control)
    found.requests += len(answers)
    unreadable: Dict[str, None] = {}
    for key, (refs, left_out) in plan.items():
        texts: List[Any] = [own[key]] if key in own else []
        for ref in refs:
            if ref in batched:
                texts.append(batched[ref])
                continue
            answer = answers.get(uris[ref])
            if answer is None:  # not sent: Stop came first, or the stage was cut off
                if cut:
                    found.failures.setdefault(key, CUT_OFF)
                continue
            reason = _failure(answer)
            if reason:
                found.failures.setdefault(key, reason)
            elif _denied(answer):
                unreadable[OBJECT_LABELS[_comment_type(ref)]] = None
            elif getattr(answer, "ok", False):
                records = _items(answer)
                texts.extend(item.get("comment") for item in records if len(records) == 1)
        text = join_comments(texts, left_out)
        if text:
            found.comments[key] = text
            found.parts[key] = [part for part in texts if isinstance(part, str) and part.strip()]
            if left_out:
                found.left_out[key] = left_out
    found.unreadable = list(unreadable)
    return found


def fetch_address_comments(
    ctx: Any,
    addresses: Sequence[str],
    *,
    views: Sequence[str] = (),
    request_fn: Optional[RequestFn] = None,
    control: Optional[OperationControl] = None,
    max_requests: Optional[int] = None,
    batch_fn: Optional[RequestFn] = None,
) -> Comments:
    """
    The comment of each address, keyed by the address as given: for a caller that has only addresses.

    One ``ipv4address`` / ``ipv6address`` request for each address and each of ``views`` (``ViewScope.all_views()``
    or the one requested view; none: one unscoped request) asks for ``objects``, then ``fetch_object_comments``
    reads the objects. The comments an address has in several views are joined. ``max_requests`` caps the
    whole call: at most half of it goes to the address requests, the rest to their objects (counted one each,
    batched or not), and the addresses that no longer fit are in ``skipped``.
    A caller that looks the address up itself adds ``objects`` to its own request and calls
    ``fetch_object_comments`` instead, which saves the address requests.
    """
    found = Comments()
    per_address = max(1, len(views))
    jobs: Dict[str, Tuple[str, str]] = {}  # uri -> (address, view)
    for address in dict.fromkeys(addresses):
        if max_requests is not None and len(jobs) + per_address > max_requests // 2:
            found.skipped.append(address)
            continue
        base = (OBJECTS_URI_V6 if ":" in address else OBJECTS_URI).format(ip=address)
        for view, uri in scoped_uris(base, views):
            jobs[uri] = (address, view)
    answers, cut = _send_all(ctx, list(jobs), request_fn, control)
    found.requests = len(answers)
    if cut:
        for address, _view in jobs.values():
            found.failures.setdefault(address, CUT_OFF)

    objects: Dict[Tuple[str, str, int], Sequence[str]] = {}
    for uri, answer in answers.items():
        address, view = jobs[uri]
        reason = _failure(answer) or ("Infoblox refused the request (permission)." if _denied(answer) else "")
        if reason:
            found.failures.setdefault(address, reason)
        elif getattr(answer, "ok", False):
            for index, item in enumerate(_items(answer)):
                objects[(address, view, index)] = item.get("objects") or []

    remaining = None if max_requests is None else max(0, max_requests - found.requests)
    read = fetch_object_comments(
        ctx, objects, request_fn=request_fn, control=control, max_requests=remaining, batch_fn=batch_fn,
    )
    found.requests += read.requests
    found.unreadable = read.unreadable
    texts: Dict[str, List[str]] = {}
    for (address, _view, _index), text in read.comments.items():
        texts.setdefault(address, []).append(text)
    found.comments = {address: join_comments(parts) for address, parts in texts.items()}
    for (address, _view, _index), reason in read.failures.items():
        found.failures.setdefault(address, reason)
    found.skipped.extend(dict.fromkeys(address for address, _view, _index in read.skipped if address not in found.skipped))
    return found


def network_comment_uri(cidr: str, network_view: str = "") -> str:
    """The request for the comment of one network (``ipv6network`` for an IPv6 CIDR), limited to a view when given."""
    return scope_network((NETWORK_COMMENT_URI_V6 if ":" in cidr else NETWORK_COMMENT_URI).format(cidr=cidr), network_view)


def fetch_network_comments(
    ctx: Any,
    networks: Iterable[Tuple[str, str]],
    *,
    request_fn: Optional[RequestFn] = None,
    control: Optional[OperationControl] = None,
) -> Comments:
    """
    The comment of each ``(cidr, network view)``, keyed by that pair: one request for each distinct pair.
    A view of "" asks every view, and the comments of the networks that answer are joined. A read the account
    has no permission for is no failure: ``unreadable`` is then ``["networks"]``.
    """
    found = Comments()
    pairs = [pair for pair in dict.fromkeys(networks) if pair[0]]
    uris = {pair: network_comment_uri(*pair) for pair in pairs}
    answers, cut = _send_all(ctx, list(uris.values()), request_fn, control)
    found.requests = len(answers)
    for pair, uri in uris.items():
        answer = answers.get(uri)
        if answer is None:
            if cut:
                found.failures[pair] = CUT_OFF
            continue
        reason = _failure(answer)
        if reason:
            found.failures[pair] = reason
        elif _denied(answer):
            found.unreadable = [OBJECT_LABELS["network"]]
        elif getattr(answer, "ok", False):
            text = join_comments(item.get("comment") for item in _items(answer) if item.get("network") == pair[0])
            if text:
                found.comments[pair] = text
    return found
