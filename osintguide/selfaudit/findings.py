from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("high", "medium", "low", "info")


@dataclass
class Finding:
    id: str
    source: str
    severity: str
    title: str
    evidence: dict = field(default_factory=dict)
    fix: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError("bad severity: %s" % self.severity)


@dataclass
class SourceResult:
    id: str
    status: str  # ok | partial | skipped | error | manual (a step for a person; nothing was checked by the tool)
    reason: str = ""
    findings: list = field(default_factory=list)
    attribution: str = ""  # credit a data source requires wherever its data is shown
