# Inherited Supply Chain Risk Pipeline (BEAR PoC)

A lightweight Python proof-of-concept pipeline for measuring **inherited supply chain risk** across open-source dependency trees by combining **OpenSSF Scorecard**, **OSV**, **deps.dev**, and **Syft SBOM** inputs into a **GUAC-style dependency graph** and empirical dataset.

Built to explore the three core research questions from the OpenSSF BEAR project:
1. **Which OpenSSF Scorecard checks fail most often** across dependency trees?
2. **How often do well-scored projects** (Scorecard ≥ 7.0) depend on weak packages (Scorecard < 5.0 or known OSV vulnerabilities)?
3. **Do many independent projects rely on the same few weak packages**?

---

## Architecture

```text
  [Target Packages (npm / PyPI / Cargo)] ──▶ deps.dev v3 API (:dependencies + SOURCE_REPO)
                    or
  [Syft SBOM (SPDX / CycloneDX JSON)]     ──▶ Local SBOM parser (sbom.py)
                                                       │
                                                       ▼
                                      Unique Packages & Source Repos
                                       ├──▶ OpenSSF Scorecard (deps.dev / api.scorecard.dev)
                                       └──▶ OSV.dev Batch API (/v1/querybatch)
                                                       │
                                                       ▼
                     ┌─────────────────────────────────┴─────────────────────────────────┐
                     ▼                                 ▼                                 ▼
          results/dataset.json             results/guac_graph.json              results/report.md
       (Structured metrics & tree)      (Package/Repo/Scorecard/Vuln)       (Q1, Q2, Q3 summary)
```

---

## Initial Findings (Live 10-Project Run)

Running the pipeline against 10 widely used packages (`5 npm`, `5 PyPI` — `308` unique package versions across `169` unique GitHub repositories with Scorecard data; full output in [`results/report.md`](results/report.md)):

- **Q1 (Most Failing Scorecard Checks across 169 repos):**
  - `CII-Best-Practices` failed (`<5/10`) in **98.2%** of repos (avg `0.11`)
  - `Branch-Protection` failed in **92.0%** of repos (avg `0.90`)
  - `Fuzzing` failed in **88.2%** (avg `1.18`), `Code-Review` in **73.4%**, `SAST` in **73.2%**, and `Maintained` in **65.1%** (99/169 repos scored `0/10`)
- **Q2 (Well-Scored Roots Inheriting Weak Dependencies):**
  - **40.0%** (`2/5`) of well-scored root packages (`Scorecard >= 7.0`) inherited at least one weak dependency (`Scorecard < 5.0` or OSV vulns):
    - `pkg:npm/express@5.3.0` (`8.5`) pulled 23 weak deps down to `2.0` (**gap: `+6.5`**)
    - `pkg:npm/axios@1.22.0` (`7.7`) pulled 15 weak deps down to `1.6` (**gap: `+6.1`**)
  - Combining Scorecard with OSV also surfaced vulnerabilities in otherwise well-scored dependencies (e.g., `pypi:starlette@0.41.3` had Scorecard `7.2` alongside 14 known OSV records).
- **Q3 (Shared Weak Packages Across Projects):**
  - `npm:debug@4.4.3` (Scorecard `2.6`) appeared across **3** independent root trees (`express`, `next`, `eslint`), while `npm:picocolors` (`3.2`), `npm:source-map-js` (`2.8`), `npm:hasown` (`4.0`), `npm:get-intrinsic` (`3.8`), `npm:gopd` (`3.8`), and `pypi:annotated-types` (`4.2`) each appeared across **2** independent trees.

---

## Quickstart

```bash
python -m pip install -r requirements.txt

# Run unit tests (deterministic offline fixtures)
python -m pytest -v

# Run live analysis across sample targets (writes results/dataset.json, guac_graph.json, report.md)
PYTHONPATH=src python -m bear_risk --targets sample_targets.json --out results

# Or ingest a Syft SPDX / CycloneDX JSON SBOM directly
PYTHONPATH=src python -m bear_risk --sbom sample_syft_spdx.json --out results_sbom
```

*(On Windows PowerShell, set `$env:PYTHONPATH="src"` before `python -m bear_risk ...`.)*

---

## Repository Layout

- `src/bear_risk/models.py` — Normalized package, Scorecard, OSV, and dependency-edge models.
- `src/bear_risk/sbom.py` — Syft SPDX 2.3 JSON and CycloneDX JSON SBOM parser with PURL extraction.
- `src/bear_risk/clients.py` — Cached clients for `deps.dev`, `api.scorecard.dev`, and `osv.dev`.
- `src/bear_risk/analyzer.py` — Risk evaluation, Q1/Q2/Q3 aggregations, Markdown report, and GUAC-style node/edge export.
- `src/bear_risk/cli.py` — CLI entry point supporting live targets and local SBOM files.
- `tests/test_analyzer.py` — Unit tests for SBOM loading, PURL parsing, graph edges, and Q1–Q3 calculations.
- `results/` — Generated dataset, GUAC-style graph, and Markdown report from the 10-project live run.
