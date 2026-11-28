"""The Description of an address for a names job (R4-08c): the ``describe`` function of ``names_lookup.lookup``.

Infoblox keeps comments on the objects that use an address; the one function that reads them is issue 232's
``cn_tool.utils.address_comments.fetch_object_comments``. ``Reader`` is the adapter between it and the names job:
it answers the text for a record that has one, **None** for a record whose reading failed, was refused for want
of permission, was left out by the request limit or was cut short (Stop, the job's time, or a fetch in which any
read failed), so that it stays unknown and a later job asks again, and it leaves out a record that was read and
has no comment (its description is then empty, and known).

No NiceGUI and no pipe: the worker calls it inside the names job, after the names and inside the job's time.
"""
from __future__ import annotations

MAX_READS = 1000  # object reads one job sends for its descriptions, at most
UNREADABLE_MAX = 8  # object types named in the outcome, each cut at LABEL_MAX characters
LABEL_MAX = 64


class Reader:
    """``reader(ctx, refs, control)`` for one names job; ``note(outcome)`` adds what the login may not read.

    ``request`` and ``batch`` stand in for the Infoblox client in a test (None: ``utils.api``'s)."""

    def __init__(self, *, max_requests=MAX_READS, request=None, batch=None):
        self.max_requests, self._request, self._batch = max_requests, request, batch
        self.unreadable = []  # the labels of the object types this login may not read (Comments.unreadable)

    def __call__(self, ctx, refs, control):
        from cn_tool.utils import address_comments  # read at call time: a test replaces the function

        self.unreadable = []
        found = address_comments.fetch_object_comments(ctx, refs, request_fn=self._request, control=control,
                                                       max_requests=self.max_requests, batch_fn=self._batch)
        self.unreadable = [str(label) for label in found.unreadable]
        # A read that Stop or the time cut short leaves keys that are neither answered nor failed: any key without a
        # text may then be one that was never asked.
        # So does a fetch with any failure: after its cutoff a read that was never sent is in neither list.
        doubtful = bool(found.failures) or (control is not None and control.stop.is_set())
        unknown = set(found.failures) | set(found.skipped)
        denied = set(self.unreadable)
        answer = {}
        for key, objects in refs.items():
            text = found.comments.get(key)
            if key in unknown or (not text and (doubtful or self._denied(address_comments, objects, denied))):
                answer[key] = None  # not read: never an empty description, which would be kept as "no comment"
            elif text:
                answer[key] = text
        return answer

    @staticmethod
    def _denied(address_comments, objects, labels):
        """Whether one of the objects of a key is of a type this login may not read (a 401 or 403 to its read)."""
        if not labels:
            return False
        return any(address_comments.OBJECT_LABELS.get(address_comments._comment_type(ref)) in labels
                   for ref in address_comments.commented_refs(objects)[0])

    def note(self, outcome):
        """Add ``details['unreadable']`` to the job's outcome when a type of object could not be read (bounded)."""
        if self.unreadable:
            outcome['details'] = dict(outcome.get('details') or {},
                                      unreadable=[label[:LABEL_MAX] for label in self.unreadable[:UNREADABLE_MAX]])
        return outcome
