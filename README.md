# Threat-Model-Generator

Generate a **STRIDE threat model** from a simple YAML description of your system â€”
with **MITRE ATT&CK**, **MITRE ATLAS**, and **OWASP LLM Top 10** mappings, and
recommended controls. Built for product security engineers who want a fast,
repeatable first-pass model they can drop into a design review or PR.

> Curated starting point for engineering discussion â€” not a replacement for
> expert threat modeling. All mappings are documented and editable in
> `threatmodel/knowledge.py`.

## Why this matters

Threat modeling stalls because it is slow and inconsistent. This tool turns a
data-flow description into a structured, framework-mapped model in seconds, so
the human time goes to judgment â€” picking the real risks and the right
mitigations â€” instead of formatting a table. The `--ai` flag extends the same
model to LLM features, which most STRIDE tools ignore.

## Install

```bash
pip install -e .
```

## Usage

```bash
# Markdown threat model to stdout
threatmodel examples/system.yaml

# Include AI/LLM threats (OWASP LLM Top 10 + MITRE ATLAS)
threatmodel examples/system.yaml --ai -o threat-model.md

# Machine-readable output for pipelines
threatmodel examples/system.yaml --ai --format json
```

## Input format

```yaml
name: Patient Telemetry Gateway
description: Edge gateway forwarding vitals to a cloud API.
elements:
  - name: Telemetry Ingest API
    type: process            # external_entity | process | data_store | data_flow
    crosses_trust_boundary: true
ai_components:
  - name: Clinician Summary LLM   # only used with --ai
```

## What it produces

- A severity-ranked findings table (High / Medium / Low).
- Per-finding detail: STRIDE category, security property, trust-boundary flag,
  framework mapping, and concrete recommended controls.
- AI findings mapped to OWASP LLM IDs and MITRE ATLAS technique IDs.

See [`examples/`](examples/) for a sample input and run `threatmodel
examples/system.yaml --ai` to see the output.

## Frameworks referenced

STRIDE Â· MITRE ATT&CK Enterprise Â· MITRE ATLAS Â· OWASP Top 10 for LLM
Applications (2025). Technique IDs are curated; verify against current revisions.

## Development

```bash
pip install -e . pytest
pytest -q
```

## License

MIT Â© 2026 Anthony N. Saunders
