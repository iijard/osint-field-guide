"""Runs sources. The target comes only from a Confirmation; there is no other way in."""
from __future__ import annotations

from .findings import SourceResult
from .gates import Confirmation, GateError


def run_audit(confirmation, transport, sources, options):
    if not isinstance(confirmation, Confirmation):
        raise GateError("a passed gate is required")
    target = confirmation.target
    options = dict(options, **confirmation.details)  # the username in person mode comes from the gate, like the target
    results = []
    for s in sources:
        try:
            results.append(s.run(target, transport, options))
        except Exception as e:  # a failing source must not stop the others, and must never read as "clean"
            results.append(SourceResult(s.ID, "error", type(e).__name__))
    return results
