"""The model file format: parse it, then refuse it if it is wrong.

Validation is deliberately collect-everything rather than fail-fast. A threat
model is written in one sitting and a reviewer needs the whole list of problems,
not the first one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "STRIDE",
    "LEVELS",
    "STATUSES",
    "Asset",
    "Boundary",
    "Component",
    "Flow",
    "Threat",
    "Model",
    "ModelError",
    "load",
    "parse",
]

STRIDE = ("spoofing", "tampering", "repudiation", "information-disclosure", "denial-of-service", "elevation-of-privilege")
LEVELS = ("low", "medium", "high")
STATUSES = ("open", "mitigated", "accepted")

_LEVEL_VALUE = {"low": 1, "medium": 2, "high": 3}


class ModelError(ValueError):
    """Raised with every problem found in a model file."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems: Tuple[str, ...] = tuple(problems)
        joined = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(f"{len(self.problems)} problem(s):\n{joined}")


@dataclass(frozen=True)
class Asset:
    id: str
    name: str
    classification: str = "internal"


@dataclass(frozen=True)
class Boundary:
    id: str
    name: str


@dataclass(frozen=True)
class Component:
    id: str
    name: str
    boundary: Optional[str] = None


@dataclass(frozen=True)
class Flow:
    source: str
    target: str
    data: Tuple[str, ...] = ()
    protocol: str = ""


@dataclass(frozen=True)
class Threat:
    id: str
    component: str
    stride: str
    title: str
    likelihood: str
    impact: str
    status: str = "open"
    mitigations: Tuple[str, ...] = ()

    @property
    def likelihood_value(self) -> int:
        return _LEVEL_VALUE[self.likelihood]

    @property
    def impact_value(self) -> int:
        return _LEVEL_VALUE[self.impact]


@dataclass
class Model:
    system: str
    assets: List[Asset] = field(default_factory=list)
    boundaries: List[Boundary] = field(default_factory=list)
    components: List[Component] = field(default_factory=list)
    flows: List[Flow] = field(default_factory=list)
    threats: List[Threat] = field(default_factory=list)

    @property
    def asset_ids(self) -> Dict[str, Asset]:
        return {asset.id: asset for asset in self.assets}

    @property
    def component_ids(self) -> Dict[str, Component]:
        return {component.id: component for component in self.components}


def _as_list(value: Any, problems: List[str], where: str) -> List[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        problems.append(f"{where} must be a list, got {type(value).__name__}")
        return []
    return value


def _require(mapping: Mapping[str, Any], key: str, problems: List[str], where: str) -> Any:
    value = mapping.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        problems.append(f"{where}: missing required field '{key}'")
        return None
    return value


def _str_list(value: Any, problems: List[str], where: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        problems.append(f"{where} must be a list of strings")
        return ()
    cleaned: List[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            cleaned.append(item.strip())
        else:
            problems.append(f"{where} contains a non-string entry: {item!r}")
    return tuple(cleaned)


def parse(document: Mapping[str, Any]) -> Tuple[Model, List[str]]:
    """Build a :class:`Model` and a list of problems. Never raises."""
    problems: List[str] = []
    if not isinstance(document, Mapping):
        return Model(system=""), ["the document must be a mapping at the top level"]

    system = document.get("system")
    if not isinstance(system, str) or not system.strip():
        problems.append("missing required field 'system'")
        system = ""

    model = Model(system=system.strip())

    for index, raw in enumerate(_as_list(document.get("assets"), problems, "assets")):
        where = f"assets[{index}]"
        if not isinstance(raw, Mapping):
            problems.append(f"{where} must be a mapping")
            continue
        asset_id = _require(raw, "id", problems, where)
        name = _require(raw, "name", problems, where)
        if asset_id and name:
            model.assets.append(
                Asset(id=str(asset_id), name=str(name), classification=str(raw.get("classification", "internal")))
            )

    for index, raw in enumerate(_as_list(document.get("trust_boundaries"), problems, "trust_boundaries")):
        where = f"trust_boundaries[{index}]"
        if not isinstance(raw, Mapping):
            problems.append(f"{where} must be a mapping")
            continue
        boundary_id = _require(raw, "id", problems, where)
        name = _require(raw, "name", problems, where)
        if boundary_id and name:
            model.boundaries.append(Boundary(id=str(boundary_id), name=str(name)))

    for index, raw in enumerate(_as_list(document.get("components"), problems, "components")):
        where = f"components[{index}]"
        if not isinstance(raw, Mapping):
            problems.append(f"{where} must be a mapping")
            continue
        component_id = _require(raw, "id", problems, where)
        name = _require(raw, "name", problems, where)
        boundary = raw.get("boundary")
        if component_id and name:
            model.components.append(
                Component(id=str(component_id), name=str(name), boundary=str(boundary) if boundary else None)
            )

    for index, raw in enumerate(_as_list(document.get("flows"), problems, "flows")):
        where = f"flows[{index}]"
        if not isinstance(raw, Mapping):
            problems.append(f"{where} must be a mapping")
            continue
        source = _require(raw, "from", problems, where)
        target = _require(raw, "to", problems, where)
        if source and target:
            model.flows.append(
                Flow(
                    source=str(source),
                    target=str(target),
                    data=_str_list(raw.get("data"), problems, f"{where}.data"),
                    protocol=str(raw.get("protocol", "")),
                )
            )

    for index, raw in enumerate(_as_list(document.get("threats"), problems, "threats")):
        where = f"threats[{index}]"
        if not isinstance(raw, Mapping):
            problems.append(f"{where} must be a mapping")
            continue
        threat_id = _require(raw, "id", problems, where)
        component = _require(raw, "component", problems, where)
        stride = _require(raw, "stride", problems, where)
        title = _require(raw, "title", problems, where)
        likelihood = _require(raw, "likelihood", problems, where)
        impact = _require(raw, "impact", problems, where)
        status = raw.get("status", "open")

        if stride and stride not in STRIDE:
            problems.append(f"{where}.stride '{stride}' is not one of: {', '.join(STRIDE)}")
            stride = None
        for label, value in (("likelihood", likelihood), ("impact", impact)):
            if value and value not in LEVELS:
                problems.append(f"{where}.{label} '{value}' is not one of: {', '.join(LEVELS)}")
                if label == "likelihood":
                    likelihood = None
                else:
                    impact = None
        if status not in STATUSES:
            problems.append(f"{where}.status '{status}' is not one of: {', '.join(STATUSES)}")
            status = "open"

        if all((threat_id, component, stride, title, likelihood, impact)):
            model.threats.append(
                Threat(
                    id=str(threat_id),
                    component=str(component),
                    stride=str(stride),
                    title=str(title),
                    likelihood=str(likelihood),
                    impact=str(impact),
                    status=str(status),
                    mitigations=_str_list(raw.get("mitigations"), problems, f"{where}.mitigations"),
                )
            )

    problems.extend(_referential_problems(model))
    return model, problems


def _referential_problems(model: Model) -> List[str]:
    """Cross-reference checks, run once every entity exists."""
    problems: List[str] = []

    for kind, items in (
        ("assets", model.assets),
        ("trust_boundaries", model.boundaries),
        ("components", model.components),
        ("threats", model.threats),
    ):
        seen: Dict[str, int] = {}
        for item in items:
            seen[item.id] = seen.get(item.id, 0) + 1
        for identifier, count in seen.items():
            if count > 1:
                problems.append(f"{kind}: duplicate id '{identifier}' ({count} entries)")

    boundary_ids = {boundary.id for boundary in model.boundaries}
    component_ids = {component.id for component in model.components}
    asset_ids = {asset.id for asset in model.assets}

    for component in model.components:
        if component.boundary and component.boundary not in boundary_ids:
            problems.append(f"components: '{component.id}' references unknown boundary '{component.boundary}'")

    for flow in model.flows:
        for endpoint in (flow.source, flow.target):
            if endpoint not in component_ids:
                problems.append(f"flows: '{flow.source}' → '{flow.target}' references unknown component '{endpoint}'")
        for asset_id in flow.data:
            if asset_id not in asset_ids:
                problems.append(f"flows: '{flow.source}' → '{flow.target}' carries unknown asset '{asset_id}'")

    for threat in model.threats:
        if threat.component not in component_ids:
            problems.append(f"threats: '{threat.id}' references unknown component '{threat.component}'")
        if threat.status == "mitigated" and not threat.mitigations:
            problems.append(f"threats: '{threat.id}' is marked mitigated but lists no mitigation")

    return problems


def load(path: Path) -> Model:
    """Read a YAML file and validate it, raising :class:`ModelError` on failure."""
    import yaml  # imported lazily so `--help` works without the dependency

    if not path.exists():
        raise ModelError([f"no such file: {path}"])
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ModelError([f"{path.name} is not valid YAML: {error}"]) from error

    if not isinstance(document, dict):
        raise ModelError([f"{path.name} must contain a mapping at the top level"])

    model, problems = parse(document)
    if problems:
        raise ModelError(problems)
    return model
