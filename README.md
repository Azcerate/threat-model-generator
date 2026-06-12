<h1 align="center">Threat-Model-Generator</h1>

<p align="center">
  <em>Deterministic, framework-mapped STRIDE threat models from a declarative system description.</em>
</p>

<p align="center">
  <a href="https://github.com/Azcerate/threat-model-generator/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Azcerate/threat-model-generator/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="Status" src="https://img.shields.io/badge/status-research--preview-orange">
</p>

---

## Abstract

Threat modeling is widely endorsed yet inconsistently practiced: it is manual,
expert-dependent, and rarely reproducible across reviewers. **Threat-Model-Generator**
treats a system as a typed data-flow description and deterministically derives a
STRIDE threat model in which every finding is mapped to an industry control
framework (MITRE ATT&CK, MITRE ATLAS, and the OWASP Top 10 for LLM Applications).
The goal is not to replace expert judgment but to make the mechanical portion of
threat modeling reproducible, auditable, and version-controllable — shifting human
effort from enumeration to evaluation.

## Table of Contents

- [Motivation](#motivation)
- [Approach](#approach)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Input Specification](#input-specification)
- [Framework Alignment](#framework-alignment)
- [Worked Example](#worked-example)
- [Limitations and Threats to Validity](#limitations-and-threats-to-validity)
- [Roadmap](#roadmap)
- [References](#references)
- [Citation](#citation)
- [Author](#author)
- [License](#license)

## Motivation

Two failure modes dominate applied threat modeling. First, **inconsistency**: two
engineers modeling the same system produce different artifacts, so coverage cannot
be measured or regression-tested. Second, **cost**: because the enumeration step is
manual, threat modeling is skipped under deadline pressure precisely when it matters
most. This tool addresses both by making enumeration a pure function of the system
description. Given the same input, it always produces the same model, which means a
threat model can live in version control next to the code it describes and be diffed
on every change.

The `--ai` mode extends the same discipline to machine-learning components, mapping
LLM-specific risks to MITRE ATLAS — a surface that conventional STRIDE tooling does
not address.

## Approach

The tool models a system as a classic data-flow graph of four element types
(external entity, process, data store, data flow). For each element it applies the
STRIDE categories that are relevant to that element type, then attaches (a) the
security property at risk, (b) curated MITRE ATT&CK / ATLAS technique references,
(c) recommended controls, and (d) a heuristic severity that escalates findings which
cross a trust boundary or affect authentication, authorization, or confidentiality.
The knowledge base is a single, auditable module (`threatmodel/knowledge.py`) so that
mappings are transparent and editable rather than hidden behind a model.

## Architecture

```mermaid
flowchart LR
    A[System description<br/>YAML] --> B[Validator]
    B --> C[STRIDE engine]
    K[(Knowledge base<br/>STRIDE x ATT&CK/ATLAS/OWASP-LLM)] --> C
    C --> D[Findings<br/>severity-ranked]
    D --> E[Markdown report]
    D --> F[JSON for CI/pipelines]
```

## Installation

```bash
git clone https://github.com/Azcerate/threat-model-generator.git
cd threat-model-generator
pip install -e .
```

Requires Python 3.9+. The only runtime dependency is PyYAML.

## Usage

```bash
# Human-readable Markdown model
threatmodel examples/system.yaml

# Include AI/LLM threats (OWASP LLM Top 10 + MITRE ATLAS)
threatmodel examples/system.yaml --ai -o threat-model.md

# Machine-readable output for CI gating or downstream tooling
threatmodel examples/system.yaml --ai --format json
```

## Input Specification

```yaml
name: Patient Telemetry Gateway
description: Edge gateway forwarding device vitals to a cloud API.
elements:
  - name: Telemetry Ingest API
    type: process              # external_entity | process | data_store | data_flow
    crosses_trust_boundary: true
ai_components:
  - name: Clinician Summary LLM   # only evaluated under --ai
```

## Framework Alignment

| Layer | Standard | How it is used |
|-------|----------|----------------|
| Methodology | STRIDE | Per-element threat enumeration |
| Adversary TTPs | MITRE ATT&CK (Enterprise) | Technique references per finding |
| AI/ML adversary TTPs | MITRE ATLAS | Technique references for `--ai` findings |
| AI risk taxonomy | OWASP Top 10 for LLM Applications (2025) | Risk identity for `--ai` findings |

Mappings are curated starting points and are versioned in `threatmodel/knowledge.py`;
they should be reviewed against current framework revisions before formal use.

## Worked Example

`examples/system.yaml` (a medical-telemetry gateway with an LLM assistant) yields a
severity-ranked model of 32 findings under `--ai`, including trust-boundary-crossing
information-disclosure risks on the ingest path and prompt-injection (OWASP LLM01 /
MITRE ATLAS AML.T0051) on the assistant. A rendered sample is committed at
[`examples/sample_threat_model.md`](examples/sample_threat_model.md).

## Limitations and Threats to Validity

- **Completeness.** The tool enumerates threats implied by element type; it does not
  infer business-logic abuse cases or chained multi-step attacks. It is a floor, not
  a ceiling, for analysis.
- **Severity is heuristic.** Severity is derived from category and trust-boundary
  crossing, not from asset valuation or exploit likelihood. Treat it as triage, not risk acceptance.
- **Mapping currency.** Framework technique IDs evolve; curated mappings require
  periodic review.
- **Garbage-in / garbage-out.** Model quality is bounded by the fidelity of the
  data-flow description provided.

## Roadmap

- Data-flow diagram (DFD) rendering from the same specification.
- Optional likelihood scoring via configurable weighting.
- Importers for common IaC formats to reduce manual modeling.

## References

1. Shostack, A. *Threat Modeling: Designing for Security.* Wiley, 2014.
2. MITRE. *ATT&CK.* https://attack.mitre.org/
3. MITRE. *ATLAS (Adversarial Threat Landscape for AI Systems).* https://atlas.mitre.org/
4. OWASP. *Top 10 for Large Language Model Applications (2025).* https://genai.owasp.org/
5. NIST. *SP 800-154, Guide to Data-Centric System Threat Modeling (Draft).*

## Citation

If you reference this tool in academic or professional work, please cite it using the
metadata in [`CITATION.cff`](CITATION.cff), or:

```bibtex
@software{saunders_threat_model_generator,
  author  = {Saunders, Anthony N.},
  title   = {Threat-Model-Generator: Deterministic STRIDE Threat Modeling with MITRE and OWASP Mappings},
  year    = {2026},
  url     = {https://github.com/Azcerate/threat-model-generator}
}
```

## Author

**Anthony N. Saunders, MSCS, CISM, CISA** — Product Security & AI Security Engineer.
Research interests: secure software development lifecycle, AI/LLM security, and
medical-device cybersecurity.

## License

Released under the [MIT License](LICENSE).
