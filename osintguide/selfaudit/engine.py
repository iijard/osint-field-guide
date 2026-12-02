"""Runs sources. The target comes only from a Confirmation; there is no other way in."""
from __future__ import annotations

from .findings import SourceResult
from .gates import Confirmation, GateError


GATE_OPTIONS = frozenset({"username"})


def run_audit(confirmation, transport, sources, options):
    if not isinstance(confirmation, Confirmation):
        raise GateError("a passed gate is required")
    target = confirmation.target
    options = {k: v for k, v in options.items() if k not in GATE_OPTIONS}
    options.update(confirmation.details)  # the username in person mode comes from the gate, like the target
    results = []
    for s in sources:
        if getattr(s, "MODE", None) != confirmation.mode:
            raise GateError("source %s cannot run in %s mode" % (getattr(s, "ID", s), confirmation.mode))
        try:
            results.append(s.run(target, transport, options))
        except Exception as e:  # a failing source must not stop the others, and must never read as "clean"
            results.append(SourceResult(s.ID, "error", type(e).__name__))
    return results
