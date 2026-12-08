from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

from threatmodel.schema import ModelError, load, parse


def _minimal(**overrides: Any) -> Dict[str, Any]:
    document: Dict[str, Any] = {
        "system": "Test system",
        "components": [{"id": "api", "name": "API"}],
        "threats": [
            {
                "id": "T-1",
                "component": "api",
                "stride": "spoofing",
                "title": "Impersonation",
                "likelihood": "high",
                "impact": "high",
            }
        ],
    }
    document.update(overrides)
    return document


def test_parses_a_minimal_model() -> None:
    model, problems = parse(_minimal())

    assert problems == []
    assert model.system == "Test system"
    assert model.components[0].id == "api"
    assert model.threats[0].status == "open"


def test_missing_system_is_reported() -> None:
    document = _minimal()
    del document["system"]

    _model, problems = parse(document)

    assert any("missing required field 'system'" in problem for problem in problems)


def test_missing_threat_field_is_reported() -> None:
    document = {
        "system": "S",
        "components": [{"id": "api", "name": "API"}],
        "threats": [{"id": "T-1", "component": "api", "stride": "spoofing", "title": "x", "likelihood": "high"}],
    }
    _model, problems = parse(document)

    assert any("missing required field 'impact'" in problem for problem in problems)


def test_unknown_stride_is_rejected() -> None:
    document = _minimal()
    document["threats"][0]["stride"] = "sabotage"

    _model, problems = parse(document)

    assert any("is not one of" in problem and "spoofing" in problem for problem in problems)


def test_unknown_level_is_rejected() -> None:
    document = _minimal()
    document["threats"][0]["likelihood"] = "certain"

    _model, problems = parse(document)

    assert any("'certain' is not one of: low, medium, high" in problem for problem in problems)


def test_unknown_status_is_rejected() -> None:
    document = _minimal()
    document["threats"][0]["status"] = "maybe"

    _model, problems = parse(document)

    assert any("status 'maybe'" in problem for problem in problems)


def test_threat_must_reference_a_component() -> None:
    document = _minimal()
    document["threats"][0]["component"] = "ghost"

    _model, problems = parse(document)

    assert any("references unknown component 'ghost'" in problem for problem in problems)


def test_component_must_reference_a_known_boundary() -> None:
    document = _minimal()
    document["components"][0]["boundary"] = "nowhere"

    _model, problems = parse(document)

    assert any("references unknown boundary 'nowhere'" in problem for problem in problems)


def test_flow_must_reference_known_components_and_assets() -> None:
    document = _minimal()
    document["assets"] = [{"id": "data", "name": "Data"}]
    document["flows"] = [{"from": "api", "to": "void", "data": ["data", "secrets"]}]

    _model, problems = parse(document)

    assert any("unknown component 'void'" in problem for problem in problems)
    assert any("unknown asset 'secrets'" in problem for problem in problems)


def test_duplicate_ids_are_reported() -> None:
    document = _minimal()
    document["components"] = [{"id": "api", "name": "API"}, {"id": "api", "name": "API again"}]

    _model, problems = parse(document)

    assert any("duplicate id 'api'" in problem for problem in problems)


def test_mitigated_without_mitigation_is_reported() -> None:
    document = _minimal()
    document["threats"][0]["status"] = "mitigated"

    _model, problems = parse(document)

    assert any("marked mitigated but lists no mitigation" in problem for problem in problems)


def test_non_mapping_document_is_reported() -> None:
    _model, problems = parse(["not", "a", "mapping"])  # type: ignore[arg-type]

    assert problems == ["the document must be a mapping at the top level"]


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ModelError, match="no such file"):
        load(tmp_path / "absent.yml")


def test_invalid_yaml_raises(tmp_path: Path) -> None:
    path = tmp_path / "broken.yml"
    path.write_text("system: [unclosed\n", encoding="utf-8")

    with pytest.raises(ModelError, match="not valid YAML"):
        load(path)


def test_example_model_is_valid() -> None:
    model = load(Path(__file__).resolve().parents[1] / "examples" / "payments-api.yml")

    assert model.system == "Payments API"
    assert len(model.components) == 6
    assert len(model.threats) == 6
    assert load(Path(__file__).resolve().parents[1] / "examples" / "payments-api.yml").flows[0].source == "merchant"


def test_load_round_trips_a_written_file(tmp_path: Path) -> None:
    path = tmp_path / "model.yml"
    path.write_text(yaml.safe_dump(_minimal()), encoding="utf-8")

    assert load(path).threats[0].id == "T-1"
