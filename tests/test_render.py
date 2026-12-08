from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatmodel.cli import EXIT_INVALID, EXIT_OK, EXIT_RISK, main
from threatmodel.render import to_dict, to_markdown, to_mermaid
from threatmodel.schema import load

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "payments-api.yml"


@pytest.fixture(scope="module")
def payments() -> object:
    return load(EXAMPLE)


def test_markdown_has_every_section(payments: object) -> None:
    text = to_markdown(payments)  # type: ignore[arg-type]

    assert "# Threat model — Payments API" in text
    assert "## Severity distribution" in text
    assert "## Open risks" in text
    assert "```mermaid" in text
    assert "T-01" in text
    assert "**none**" in text  # T-04 has no mitigation


def test_markdown_counts_open_and_closed(payments: object) -> None:
    text = to_markdown(payments)  # type: ignore[arg-type]

    assert "## Mitigated and accepted" in text
    assert "(accepted)" in text
    assert "(mitigated)" in text


def test_mermaid_groups_by_boundary(payments: object) -> None:
    diagram = to_mermaid(payments)  # type: ignore[arg-type]

    assert diagram.startswith("flowchart LR")
    assert 'subgraph dmz["DMZ"]' in diagram
    assert 'merchant -->|"HTTPS"| gateway' in diagram
    assert 'gateway -->|"mTLS"| api' in diagram


def test_mermaid_escapes_identifiers() -> None:
    from threatmodel.schema import Component, Model

    model = Model(system="s", components=[Component(id="api-1", name="API v1")])

    assert 'api_1["API v1"]' in to_mermaid(model)


def test_json_attaches_severity(payments: object) -> None:
    payload = to_dict(payments)  # type: ignore[arg-type]

    assert payload["system"] == "Payments API"
    first = payload["threats"][0]
    assert first["id"] == "T-01"
    assert first["severity"] == "critical"
    assert first["score"] == 9
    assert payload["summary"]["total"] == 6


def test_cli_prints_markdown(payments: object, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLE)]) == EXIT_OK
    assert "Threat model — Payments API" in capsys.readouterr().out


def test_cli_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLE), "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)

    assert payload["summary"]["open"] == 4


def test_cli_mermaid_only(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLE), "--mermaid"]) == EXIT_OK
    output = capsys.readouterr().out

    assert output.startswith("flowchart LR")
    assert "# Threat model" not in output


def test_cli_writes_markdown_file(tmp_path: Path) -> None:
    target = tmp_path / "report.md"

    assert main([str(EXAMPLE), "--markdown", str(target), "--quiet"]) == EXIT_OK
    assert "Payments API" in target.read_text(encoding="utf-8")


def test_cli_check_fails_on_high_open_threats(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLE), "--check", "--quiet"]) == EXIT_RISK
    error = capsys.readouterr().err

    assert "check failed" in error
    assert "T-01" in error


def test_cli_check_passes_with_a_higher_floor_of_accepted_risk(tmp_path: Path) -> None:
    model = tmp_path / "clean.yml"
    model.write_text(
        "\n".join(
            [
                "system: Clean",
                "components:",
                "  - id: api",
                "    name: API",
                "threats:",
                "  - id: T-1",
                "    component: api",
                "    stride: spoofing",
                "    title: Handled",
                "    likelihood: high",
                "    impact: high",
                "    status: mitigated",
                "    mitigations:",
                "      - mTLS",
            ]
        ),
        encoding="utf-8",
    )

    assert main([str(model), "--check", "--quiet"]) == EXIT_OK


def test_cli_rejects_an_invalid_model(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "broken.yml"
    broken.write_text("system: X\ncomponents: []\nthreats:\n  - id: T\n", encoding="utf-8")

    assert main([str(broken)]) == EXIT_INVALID
    assert "invalid model" in capsys.readouterr().err
