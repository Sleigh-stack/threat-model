from __future__ import annotations

import pytest

from threatmodel import risk
from threatmodel.schema import Threat


def _threat(likelihood: str, impact: str, status: str = "open", identifier: str = "T") -> Threat:
    return Threat(
        id=identifier,
        component="api",
        stride="spoofing",
        title="t",
        likelihood=likelihood,
        impact=impact,
        status=status,
    )


@pytest.mark.parametrize(
    ("likelihood", "impact", "expected_score", "expected_severity"),
    [
        ("low", "low", 1, "low"),
        ("low", "medium", 2, "low"),
        ("medium", "low", 2, "low"),
        ("low", "high", 3, "medium"),
        ("medium", "medium", 4, "medium"),
        ("high", "low", 3, "medium"),
        ("medium", "high", 6, "high"),
        ("high", "medium", 6, "high"),
        ("high", "high", 9, "critical"),
    ],
)
def test_matrix(likelihood: str, impact: str, expected_score: int, expected_severity: str) -> None:
    threat = _threat(likelihood, impact)

    assert risk.score(threat) == expected_score
    assert risk.severity_of(threat) == expected_severity


def test_open_risks_orders_worst_first_and_filters() -> None:
    low = _threat("low", "low", identifier="L")
    critical = _threat("high", "high", identifier="C")
    closed = _threat("high", "high", status="mitigated", identifier="M")

    ordered = risk.open_risks([low, closed, critical])

    assert [threat.id for threat in ordered] == ["C", "L"]


def test_open_risks_respects_the_severity_floor() -> None:
    threats = [_threat("low", "low", identifier="L"), _threat("high", "high", identifier="C")]

    assert [threat.id for threat in risk.open_risks(threats, "high")] == ["C"]
    assert risk.open_risks(threats, "critical")[0].id == "C"


def test_summarise_counts() -> None:
    threats = [
        _threat("high", "high"),
        _threat("medium", "medium", status="mitigated"),
        _threat("low", "low", status="accepted"),
    ]

    summary = risk.summarise(threats)

    assert summary["total"] == 3
    assert summary["open"] == 1
    assert summary["mitigated"] == 1
    assert summary["accepted"] == 1
    assert summary["by_severity"]["critical"] == 1
    assert summary["open_by_severity"] == {"critical": 1}


def test_worst_open() -> None:
    threats = [_threat("medium", "high"), _threat("high", "high"), _threat("high", "high", status="mitigated")]

    assert risk.worst_open(threats) == ("critical", 1)
    assert risk.worst_open([]) == ("none", 0)
