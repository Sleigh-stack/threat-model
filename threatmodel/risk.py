"""Risk scoring: a documented matrix, not a black box.

``score = likelihood × impact`` on a 1–3 scale per axis gives 1–9. The bands are
fixed in code so two reviewers scoring the same model reach the same severity.
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, List, Sequence, Tuple

from .schema import Threat

__all__ = ["Severity", "score", "severity_of", "rank", "summarise", "open_risks"]

_BANDS = ((8, "critical"), (5, "high"), (3, "medium"), (0, "low"))
_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

Severity = str


def score(threat: Threat) -> int:
    """Likelihood × impact, 1–9."""
    return threat.likelihood_value * threat.impact_value


def severity_of(threat: Threat) -> Severity:
    """Band the score into a named severity."""
    value = score(threat)
    for threshold, label in _BANDS:
        if value >= threshold:
            return label
    return "low"


def rank(threat: Threat) -> int:
    """Sort key: severity first, then raw score, then id for stability."""
    return _ORDER[severity_of(threat)] * 100 + score(threat)


def _is_open(threat: Threat) -> bool:
    return threat.status == "open"


def open_risks(threats: Sequence[Threat], minimum: Severity = "low") -> List[Threat]:
    """Open threats at or above ``minimum`` severity, worst first."""
    floor = _ORDER[minimum]
    selected = [threat for threat in threats if _is_open(threat) and _ORDER[severity_of(threat)] >= floor]
    return sorted(selected, key=lambda threat: (-rank(threat), threat.id))


def summarise(threats: Sequence[Threat]) -> Dict[str, object]:
    """Counts by severity, status and STRIDE category."""
    by_severity: Counter = Counter()
    by_status: Counter = Counter()
    by_stride: Counter = Counter()
    open_by_severity: Counter = Counter()

    for threat in threats:
        severity = severity_of(threat)
        by_severity[severity] += 1
        by_status[threat.status] += 1
        by_stride[threat.stride] += 1
        if _is_open(threat):
            open_by_severity[severity] += 1

    return {
        "total": len(threats),
        "open": by_status.get("open", 0),
        "mitigated": by_status.get("mitigated", 0),
        "accepted": by_status.get("accepted", 0),
        "by_severity": dict(by_severity),
        "open_by_severity": dict(open_by_severity),
        "by_stride": dict(by_stride),
    }


def worst_open(threats: Sequence[Threat]) -> Tuple[str, int]:
    """Highest severity among open threats, and how many sit at that level."""
    open_threats = [threat for threat in threats if _is_open(threat)]
    if not open_threats:
        return ("none", 0)
    counts = Counter(severity_of(threat) for threat in open_threats)
    top = max(counts, key=lambda label: _ORDER[label])
    return (top, counts[top])
