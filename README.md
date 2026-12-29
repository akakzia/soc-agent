<p align="center">
  <img src="docs/assets/logo.svg" alt="soc-agent logo" width="140">
</p>

<h1 align="center">soc-agent</h1>

<p align="center">
  <b>An LLM agent that investigates security alerts, and shows its evidence.</b>
</p>

<p align="center">
  <img alt="Python 3.13" src="https://img.shields.io/badge/python-3.13-3776AB?logo=python&logoColor=white">
  <a href="https://docs.astral.sh/uv/"><img alt="uv" src="https://img.shields.io/badge/packaged%20with-uv-DE5FE9?logo=uv&logoColor=white"></a>
  <a href="https://docs.astral.sh/ruff/"><img alt="Ruff" src="https://img.shields.io/badge/lint-ruff-D7FF64?logo=ruff&logoColor=black"></a>
  <img alt="Tests: pytest" src="https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green"></a>
  <img alt="Status: work in progress" src="https://img.shields.io/badge/status-work%20in%20progress-orange">
</p>

<p align="center">
  <img alt="LiteLLM" src="https://img.shields.io/badge/LLMs-LiteLLM-1f2937">
  <img alt="DuckDB" src="https://img.shields.io/badge/logs-DuckDB-FFF000?logo=duckdb&logoColor=black">
  <img alt="MITRE ATT&CK" src="https://img.shields.io/badge/knowledge-MITRE%20ATT%26CK-C8102E">
  <img alt="MCP" src="https://img.shields.io/badge/serves-MCP-6E56CF">
</p>

---

## Why

Security analysts receive far more alerts than they can investigate, and most of them are false
alarms. **soc-agent** investigates each alert first: it queries the logs, looks up attacker
techniques, and drafts a report for the analyst.

It decides one thing: **escalate** the alert to a person, or **dismiss** it. Every claim in its
report points to a log event that code has confirmed exists. It only reads logs. It can
recommend an action such as isolating a host, but a person approves every action. When it can't
reach a clear verdict, the alert goes to a person. It is never dismissed by default.

## How it works

```mermaid
flowchart LR
    A[🚨 Alert] --> L{{Agent loop}}
    L -- SQL --> T[("Logs<br/>DuckDB, read-only")]
    L -- search --> K[("MITRE ATT&CK")]
    T --> L
    K --> L
    L --> R["📄 Report<br/>verdict + cited events"]
    R --> C{Evidence<br/>checks}
    C -- pass --> H[👤 Analyst reviews<br/>and approves actions]
    C -- fail --> E[👤 Escalated<br/>to an analyst]
```

| Principle | In practice |
|---|---|
| **Least privilege** | Model-written SQL runs on a read-only connection with external access and config changes locked. |
| **Evidence, not prose** | The report is a schema. Code verifies every cited event ID and ATT&CK technique ID. |
| **Empty is not innocent** | Empty query results carry a note, so the model doesn't read "no rows" as "benign". |
| **Human in the loop** | Running out of steps, an unclear answer or a failed check sends the alert to a person, never to a dismissal. |
| **Measured, not demoed** | Precision and recall on labeled alerts with real false alarms, against simple baselines. |

## Quickstart

Requires Python 3.13 and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/ahmed-akakzia/soc-agent.git
cd soc-agent
uv sync
cp .env.example .env          # add your API key
```

Check that the model answers and can request a tool call:

```bash
uv run --env-file .env scripts/smoke_test.py
```

Any model [LiteLLM](https://docs.litellm.ai/) supports works, hosted or local through Ollama.
Set it with `SOC_MODEL` in `.env`.

## Data

Datasets aren't stored in the repository. Download them into `data/`:

```bash
scripts/fetch_data.sh         # add --ait for the evaluation alerts (~96 MB)
```

| Dataset | Used for |
|---|---|
| [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets): Mimikatz LSASS dump | A recorded attack to investigate |
| [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data) | Technique lookup |
| [AIT Alert Data Set](https://github.com/ait-aecid/alert-data-set) | Labeled alerts, including false alarms, for evaluation |

## Results

Coming soon: recall, precision, cost and time per alert, compared across models and baselines.

## Roadmap

- [ ] Load a recorded attack into DuckDB and investigate it by hand
- [ ] Read-only log search tool, hardened against hostile SQL
- [ ] Agent loop without a framework, with a step budget
- [ ] ATT&CK retrieval: BM25, embeddings and rank fusion
- [ ] Structured reports, evidence checks and an approval step
- [ ] Evaluation on labeled alerts, with baselines
- [ ] Model benchmark with bootstrap confidence intervals
- [ ] LoRA fine-tune of a small open model, with the gain measured
- [ ] Prompt-injection red teaming and defenses
- [ ] Tracing, an MCP server and CI

## Project layout

```
src/soc_agent/   log tools, agent loop, ATT&CK search, reports, scoring
scripts/         command-line entry points: data loading, investigations, benchmarks
tests/           behaviour tests
docs/            glossary, case notes and design decisions
```

## Development

```bash
uv run pytest                 # all tests
uv run pytest -k tools        # one component
uv run ruff check .
```

## License

[MIT](LICENSE)
