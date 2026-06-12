"""Core threat-model engine: load a system YAML, generate findings."""
from __future__ import annotations
import dataclasses
from typing import Any
from .knowledge import STRIDE, ELEMENT_STRIDE, LLM_THREATS


@dataclasses.dataclass
class Finding:
    id: str
    element: str
    element_type: str
    category: str          # STRIDE category or "AI"
    security_property: str
    title: str
    description: str
    frameworks: list[str]
    controls: list[str]
    severity: str          # High | Medium | Low
    trust_boundary: bool


# Heuristic severity: boundary-crossing flows and privileged categories rank higher.
_HIGH = {"Spoofing", "Elevation of Privilege", "Information Disclosure"}


def _severity(category: str, crosses_boundary: bool) -> str:
    if crosses_boundary and category in _HIGH:
        return "High"
    if crosses_boundary or category in _HIGH:
        return "Medium"
    return "Low"


def _validate(system: dict[str, Any]) -> None:
    if "elements" not in system or not isinstance(system["elements"], list):
        raise ValueError("system YAML must contain a list field 'elements'")
    valid = set(ELEMENT_STRIDE)
    for i, el in enumerate(system["elements"]):
        if "name" not in el or "type" not in el:
            raise ValueError(f"element #{i} requires 'name' and 'type'")
        if el["type"] not in valid:
            raise ValueError(
                f"element '{el['name']}' has invalid type '{el['type']}'. "
                f"Valid: {sorted(valid)}")


def generate(system: dict[str, Any], include_ai: bool = False) -> list[Finding]:
    _validate(system)
    findings: list[Finding] = []
    n = 0
    for el in system["elements"]:
        etype = el["type"]
        crosses = bool(el.get("crosses_trust_boundary", etype == "data_flow"))
        for cat in ELEMENT_STRIDE[etype]:
            k = STRIDE[cat]
            n += 1
            findings.append(Finding(
                id=f"TM-{n:03d}",
                element=el["name"],
                element_type=etype,
                category=cat,
                security_property=k["property"],
                title=f"{cat} against {el['name']}",
                description=(
                    f"A {etype.replace('_', ' ')} named '{el['name']}' is exposed to "
                    f"{cat.lower()} risk, threatening {k['property'].lower()}."),
                frameworks=[f"MITRE ATT&CK: {a}" for a in k["attack"]],
                controls=k["controls"],
                severity=_severity(cat, crosses),
                trust_boundary=crosses,
            ))

    if include_ai and system.get("ai_components"):
        for comp in system["ai_components"]:
            cname = comp if isinstance(comp, str) else comp.get("name", "AI component")
            for t in LLM_THREATS:
                n += 1
                findings.append(Finding(
                    id=f"TM-{n:03d}",
                    element=cname,
                    element_type="ai_component",
                    category="AI",
                    security_property=STRIDE[t["stride"]]["property"],
                    title=f"{t['id']} {t['name']} against {cname}",
                    description=(
                        f"AI component '{cname}' is exposed to OWASP {t['id']} "
                        f"({t['name']})."),
                    frameworks=[f"OWASP LLM: {t['id']} {t['name']}"]
                               + [f"MITRE ATLAS: {a}" for a in t["atlas"]],
                    controls=t["controls"],
                    severity="High" if t["id"] in {"LLM01", "LLM06"} else "Medium",
                    trust_boundary=True,
                ))
    return findings
