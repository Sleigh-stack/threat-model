<div align="center">
  <img src="assets/banner.svg" alt="threat-model" width="100%">
</div>

<div align="center">

[![CI](https://github.com/Sleigh-stack/threat-model/actions/workflows/ci.yml/badge.svg)](https://github.com/Sleigh-stack/threat-model/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-41%20passing-2dd4bf)](tests)
[![Python](https://img.shields.io/badge/python-3.10%2B-a78bfa)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)

</div>

## The problem with threat models

Most threat models are a document someone wrote once. They drift from the system, nobody re-reads them, and
"did we mitigate that?" turns into an archaeology exercise.

This tool treats a threat model as **data**: a YAML file with a schema, cross-references that must resolve, and a
risk score computed by a documented rule. From that file it produces the review document, a data-flow diagram, and
a risk register that can fail a build.

```console
$ threat-model examples/payments-api.yml --check

# Threat model — Payments API
...
| severity | all | open |
|---|---|---|
| 🔴 critical | 1 | 1 |
| 🟠 high | 2 | 2 |
| 🟡 medium | 2 | 1 |
| 🟢 low | 1 | 0 |

$ echo $?
3
```

Exit code `3` is the point: an unmitigated critical threat stops the pipeline instead of sitting in a wiki.

## The model file

```yaml
system: Payments API

assets:
  - { id: card-data, name: Cardholder data, classification: restricted }

trust_boundaries:
  - { id: dmz, name: DMZ }

components:
  - { id: gateway, name: API gateway, boundary: dmz }
  - { id: api, name: Payments API, boundary: internal }

flows:
  - { from: gateway, to: api, data: [card-data], protocol: mTLS }

threats:
  - id: T-01
    component: gateway
    stride: spoofing            # one of the six STRIDE categories
    title: Attacker impersonates a merchant
    likelihood: high            # low | medium | high
    impact: high
    status: open                # open | mitigated | accepted
    mitigations:
      - Require mTLS client certificates per merchant
```

A complete worked example is in [`examples/payments-api.yml`](examples/payments-api.yml).

## Validation is the product

The validator collects **every** problem before failing, because a reviewer needs the whole list:

```console
$ threat-model broken.yml
invalid model:
2 problem(s):
  - threats[0].stride 'sabotage' is not one of: spoofing, tampering, repudiation,
    information-disclosure, denial-of-service, elevation-of-privilege
  - threats: 'T-04' references unknown component 'ghost'
```

Referential checks that run on every load:

| Check | Why it exists |
|---|---|
| Duplicate ids | Two threats with one id make the register unreadable |
| Unknown component/boundary/asset references | A flow into a component that does not exist is a diagram bug that becomes a real gap |
| `stride`, `likelihood`, `impact`, `status` enums | Free text turns scoring into opinion |
| `status: mitigated` with no mitigation | The single most common lie in a threat model |

## Risk scoring

`score = likelihood × impact`, each on 1–3, giving 1–9. Bands are fixed in code:

| Score | Severity |
|---|---|
| 8–9 | critical |
| 5–7 | high |
| 3–4 | medium |
| 1–2 | low |

Two people scoring the same threat with the same file get the same answer, which is the only useful property a
scoring scheme has.

## Usage

```bash
threat-model model.yml                       # Markdown report to stdout
threat-model model.yml --markdown report.md  # also write it to a file
threat-model model.yml --json                # risk register for a dashboard
threat-model model.yml --mermaid             # only the data-flow diagram
threat-model model.yml --check --min-severity high
```

Exit codes: `0` valid, `2` invalid model, `3` open threats at or above the severity floor.

## Architecture

```mermaid
flowchart LR
  A["model.yml"] --> B["schema.py<br/>parse + validate"]
  B -->|"ModelError"| X["exit 2"]
  B --> C["risk.py<br/>score · severity · open_risks"]
  C --> D["render.py<br/>Markdown · mermaid · JSON"]
  D --> E["cli.py<br/>--check · exit 3"]
```

Parsing, scoring and rendering never import each other's concerns: `render.py` takes a validated `Model`, which
means the Markdown and the JSON can never disagree.

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

```
41 passed in 0.75s
```

Every validation rule has a test that asserts the exact problem message, the risk matrix is tested at all nine
cells, and the CLI is tested for all three exit codes.

## Design notes

- **YAML, not a DSL.** If you can read YAML you can review a threat model; a custom syntax would exclude the people
  who need to review it.
- **`accepted` is a first-class status.** Accepted risk is a decision. Silently dropping a threat is not.
- **No network diagram from a cloud API.** The model is the source of truth for the diagram, so the diagram cannot
  drift.
- **One dependency.** `PyYAML`, imported lazily so `--help` works before installation.

## Licence

MIT — see [LICENSE](LICENSE).
