"""threat-model — validate a STRIDE threat model and render it for review."""

from __future__ import annotations

from .risk import score, severity_of, summarise
from .schema import (
    STRIDE,
    Asset,
    Boundary,
    Component,
    Flow,
    Model,
    ModelError,
    Threat,
    load,
    parse,
)

__version__ = "1.0.0"

__all__ = [
    "STRIDE",
    "Asset",
    "Boundary",
    "Component",
    "Flow",
    "Model",
    "ModelError",
    "Threat",
    "load",
    "parse",
    "score",
    "severity_of",
    "summarise",
    "__version__",
]
