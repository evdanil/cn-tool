from __future__ import annotations

import re
from typing import Any, Mapping


_SAFE_QUERY_VALUE_KEYS = frozenset({
    "_inheritance",
    "_max_results",
    "_paging",
    "_return_as_object",
    "_return_fields",
    "_return_fields+",
    "_return_type",
})


# The scheme and host of a full request URL.
_URL_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?]*/?")


_OBJECT_TYPE = re.compile(r"[a-z][a-z0-9_:]*")


def _redact_ref(path: str) -> str:
    """
    ``path`` (what precedes the query) without the target a request by ref names in it: the object type stays
    and what follows it becomes ``<redacted>`` (``record:host/ZG5z...:name/view`` -> ``record:host/<redacted>``).
    A leading slash and the scheme, host and base of a full URL are kept, and a path without a ref is unchanged.
    The ref starts at the first segment that holds a colon after a segment that reads as an object type (the
    opaque id is ``<id>:<name>``); a relative path that has segments but no such pair keeps its first one only.
    """
    prefix = _URL_PREFIX.match(path)
    lead = prefix.group(0) if prefix else path[:len(path) - len(path.lstrip("/"))]
    segments = path[len(lead):].split("/")
    for index in range(1, len(segments)):
        if ":" in segments[index] and _OBJECT_TYPE.fullmatch(segments[index - 1]):
            return lead + "/".join(segments[:index]) + "/<redacted>"
    if prefix or len(segments) == 1:
        return path
    return f"{lead}{segments[0]}/<redacted>"


def infoblox_debug_payloads_enabled(ctx_or_cfg: Any) -> bool:
    """Return whether explicit Infoblox troubleshooting logs are enabled."""
    cfg = getattr(ctx_or_cfg, "cfg", ctx_or_cfg)
    if not isinstance(cfg, Mapping):
        return False
    return bool(cfg.get("api_debug_payloads", False))


def redact_infoblox_target(value: Any) -> str:
    """Redact a single lookup target value for normal logs."""
    text = str(value or "").strip()
    return "<redacted>" if text else ""


def redact_infoblox_uri(uri: str) -> str:
    """Redact sensitive query values while preserving Infoblox request shape."""
    text = str(uri or "").strip()
    if not text:
        return ""
    base, sep, query = text.partition("?")
    base = _redact_ref(base)
    if not sep:
        return base
    parts = []
    for item in query.split("&"):
        if not item:
            continue
        key, has_equals, value = item.partition("=")
        if not has_equals:
            parts.append(item)
            continue
        if key in _SAFE_QUERY_VALUE_KEYS:
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}=<redacted>")
    return f"{base}?{'&'.join(parts)}" if parts else base
