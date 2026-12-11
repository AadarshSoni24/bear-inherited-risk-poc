# Inherited Supply Chain Risk Analysis (BEAR PoC Report)

- **Projects analyzed:** 10
- **Unique GitHub repositories with Scorecard data:** 169
- **Thresholds:** Well-scored root >= `7.0` | Weak dependency = Scorecard < `5.0` OR >= 1 OSV vulnerability

## Per-Project Dependency Tree Overview

| Root Package | Root Scorecard | Resolved Deps | Weak Deps | Vuln Deps | Min Dep Scorecard | Scorecard Gap |
|---|---:|---:|---:|---:|---:|---:|
| `pkg:npm/express@5.3.0` | 8.5 | 67 | 23 | 0 | 2.0 | +6.5 |
| `pkg:npm/next@16.5.1` | 6.2 | 62 | 5 | 0 | 2.8 | +3.4 |
| `pkg:npm/axios@1.22.0` | 7.7 | 28 | 15 | 0 | 1.6 | +6.1 |
| `pkg:npm/eslint@9.17.0` | 6.3 | 85 | 58 | 2 | 1.9 | +4.4 |
| `pkg:npm/vite@6.0.5` | 6.8 | 58 | 4 | 1 | 2.8 | +4.0 |
| `pkg:pypi/fastapi@0.115.6` | N/A | 8 | 2 | 1 | 4.2 | N/A |
| `pkg:pypi/flask@3.1.0` | 7.1 | 6 | 0 | 0 | 5.4 | +1.7 |
| `pkg:pypi/requests@2.34.2` | 8.2 | 4 | 0 | 0 | 6.3 | +1.9 |
| `pkg:pypi/pydantic@2.14.4` | 6.8 | 4 | 1 | 0 | 4.2 | +2.6 |
| `pkg:pypi/pytest@9.2.0` | 7.0 | 4 | 0 | 0 | 6.2 | +0.8 |

## Q1: Which OpenSSF Scorecard Checks Fail Most Often?

| Scorecard Check | Evaluated Repos | Failed (<5/10) | Zero (0/10) | Failure Rate | Avg Score |
|---|---:|---:|---:|---:|---:|
| `CII-Best-Practices` | 169 | 166 | 164 | 98.2% | 0.11 |
| `Branch-Protection` | 137 | 126 | 105 | 92.0% | 0.9 |
| `Fuzzing` | 169 | 149 | 149 | 88.2% | 1.18 |
| `Code-Review` | 169 | 124 | 42 | 73.4% | 3.09 |
| `SAST` | 168 | 123 | 123 | 73.2% | 2.27 |
| `Pinned-Dependencies` | 137 | 92 | 67 | 67.2% | 2.96 |
| `Maintained` | 169 | 110 | 99 | 65.1% | 3.25 |
| `Signed-Releases` | 14 | 8 | 8 | 57.1% | 3.71 |
| `Token-Permissions` | 137 | 74 | 74 | 54.0% | 4.54 |
| `Dependency-Update-Tool` | 2 | 1 | 1 | 50.0% | 5.0 |

## Q2: How Often Do Well-Scored Projects Depend on Weak Packages?

- **Well-scored roots (>= 7.0):** 5
- **Well-scored roots with >= 1 weak dependency:** 2 (**40.0%**)
- **Average Scorecard gap (root - weakest dep):** 6.3 | **Max gap:** 6.5

## Q3: Shared Weak Packages Across Multiple Projects

| Package | Dependents Count | Scorecard | OSV Vulns | Reasons |
|---|---:|---:|---:|---|
| `npm:debug` (`4.4.3`) | 3 | 2.6 | 0 | low_scorecard (2.6 < 5.0) |
| `npm:function-bind` (`1.1.2`) | 2 | 4.5 | 0 | low_scorecard (4.5 < 5.0) |
| `npm:generator-function` (`2.0.1`) | 2 | 2.8 | 0 | low_scorecard (2.8 < 5.0) |
| `npm:get-intrinsic` (`1.3.1`) | 2 | 3.8 | 0 | low_scorecard (3.8 < 5.0) |
| `npm:gopd` (`1.2.0`) | 2 | 3.8 | 0 | low_scorecard (3.8 < 5.0) |
| `npm:has-symbols` (`1.1.0`) | 2 | 3.8 | 0 | low_scorecard (3.8 < 5.0) |
| `npm:hasown` (`2.0.4`) | 2 | 4.0 | 0 | low_scorecard (4.0 < 5.0) |
| `npm:picocolors` (`1.1.1`) | 2 | 3.2 | 0 | low_scorecard (3.2 < 5.0) |
| `npm:source-map-js` (`1.3.0`) | 2 | 2.8 | 0 | low_scorecard (2.8 < 5.0) |
| `pypi:annotated-types` (`0.8.0`) | 2 | 4.2 | 0 | low_scorecard (4.2 < 5.0) |
| `pypi:starlette` (`0.41.3`) | 1 | 7.2 | 14 | known_osv_vulns (14) |
| `npm:cross-spawn` (`7.0.6`) | 1 | 3.2 | 3 | known_osv_vulns (3), low_scorecard (3.2 < 5.0) |
| `npm:@eslint/plugin-kit` (`0.2.8`) | 1 | N/A | 1 | known_osv_vulns (1) |
| `npm:esbuild` (`0.24.0`) | 1 | 5.0 | 1 | known_osv_vulns (1) |
| `npm:@emnapi/runtime` (`1.11.3`) | 1 | 3.6 | 0 | low_scorecard (3.6 < 5.0) |
