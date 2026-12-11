from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bear_risk.analyzer import (
    analyze_project_graph,
    build_guac_style_graph,
    summarize_ecosystem_findings,
)
from bear_risk.models import DependencyEdge, PackageRef, ScorecardSummary, VulnFinding
from bear_risk.sbom import load_syft_sbom, parse_purl


def test_parse_purl_handles_scoped_npm_and_golang():
    npm_ref = parse_purl("pkg:npm/%40scope/pkg-name@1.2.3")
    assert npm_ref == PackageRef(ecosystem="npm", name="@scope/pkg-name", version="1.2.3")

    go_ref = parse_purl("pkg:golang/github.com/gittuf/gittuf@v0.10.0")
    assert go_ref == PackageRef(ecosystem="go", name="github.com/gittuf/gittuf", version="v0.10.0")


def test_load_syft_spdx_json_detects_direct_and_indirect_deps(tmp_path: Path):
    sbom_path = Path(__file__).resolve().parents[1] / "sample_syft_spdx.json"
    root_ref, deps, edges = load_syft_sbom(sbom_path)

    assert root_ref == PackageRef("npm", "example-app", "1.0.0")
    assert (PackageRef("npm", "direct-lib", "2.1.0"), "DIRECT") in deps
    assert (PackageRef("npm", "shared-transitive", "0.9.1"), "INDIRECT") in deps
    assert len(edges) == 2


def test_load_cyclonedx_json_sbom(tmp_path: Path):
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"bom-ref": "root", "purl": "pkg:pypi/app@0.1.0"}
        },
        "components": [
            {"bom-ref": "dep1", "purl": "pkg:pypi/requests@2.31.0"},
            {"bom-ref": "dep2", "purl": "pkg:pypi/urllib3@1.26.5"},
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": ["dep1"]},
            {"ref": "dep1", "dependsOn": ["dep2"]},
        ],
    }
    p = tmp_path / "cdx.json"
    p.write_text(json.dumps(cdx), encoding="utf-8")

    root_ref, deps, edges = load_syft_sbom(p)
    assert root_ref == PackageRef("pypi", "app", "0.1.0")
    assert (PackageRef("pypi", "requests", "2.31.0"), "DIRECT") in deps
    assert (PackageRef("pypi", "urllib3", "1.26.5"), "INDIRECT") in deps
    assert len(edges) == 2


def test_ecosystem_findings_answer_all_three_bear_questions():
    root1 = PackageRef("npm", "well-scored-one", "1.0.0")
    root2 = PackageRef("npm", "well-scored-two", "2.0.0")
    strong_dep = PackageRef("npm", "strong-dep", "1.0.0")
    shared_weak = PackageRef("npm", "shared-weak", "0.1.0")

    repo_lookup = {
        root1: "github.com/org/one",
        root2: "github.com/org/two",
        strong_dep: "github.com/org/strong",
        shared_weak: "github.com/org/weak",
    }
    scorecard_lookup = {
        "github.com/org/one": ScorecardSummary(
            "github.com/org/one", 8.5, {"Maintained": 10, "Token-Permissions": 0}
        ),
        "github.com/org/two": ScorecardSummary(
            "github.com/org/two", 7.8, {"Maintained": 9, "Token-Permissions": 0}
        ),
        "github.com/org/strong": ScorecardSummary(
            "github.com/org/strong", 8.0, {"Maintained": 10, "Token-Permissions": 10}
        ),
        "github.com/org/weak": ScorecardSummary(
            "github.com/org/weak", 3.2, {"Maintained": 0, "Token-Permissions": 0}
        ),
    }
    osv_lookup = {
        shared_weak.purl: [VulnFinding(vuln_id="GHSA-0000-0000-0001")]
    }

    p1 = analyze_project_graph(
        root1,
        [(strong_dep, "DIRECT"), (shared_weak, "INDIRECT")],
        [
            DependencyEdge(root1.purl, strong_dep.purl, "DEPENDS_ON"),
            DependencyEdge(strong_dep.purl, shared_weak.purl, "DEPENDS_ON"),
        ],
        repo_lookup,
        scorecard_lookup,
        osv_lookup,
    )
    p2 = analyze_project_graph(
        root2,
        [(shared_weak, "DIRECT")],
        [DependencyEdge(root2.purl, shared_weak.purl, "DEPENDS_ON")],
        repo_lookup,
        scorecard_lookup,
        osv_lookup,
    )

    summary = summarize_ecosystem_findings([p1, p2])

    # Q1: Token-Permissions failed in 3/4 repos (75.0%), highest failure rate
    top_failing = summary["q1_most_failing_scorecard_checks"][0]
    assert top_failing["check"] == "Token-Permissions"
    assert top_failing["failure_rate_pct"] == 75.0

    # Q2: 2/2 well-scored roots depend on weak packages
    q2 = summary["q2_inherited_risk_summary"]
    assert q2["well_scored_roots_count"] == 2
    assert q2["well_scored_with_weak_deps_count"] == 2
    assert q2["pct_well_scored_with_weak_deps"] == 100.0
    assert q2["max_scorecard_gap"] == 5.3

    # Q3: shared-weak appears across both independent root projects
    q3 = summary["q3_shared_weak_packages"]
    assert len(q3) == 1
    assert q3[0]["package"] == "npm:shared-weak"
    assert q3[0]["dependent_project_count"] == 2
    assert q3[0]["osv_vuln_count"] == 1

    # GUAC graph preserves package, source, scorecard, and vuln relationships
    graph = build_guac_style_graph([p1, p2])
    edge_types = {e["type"] for e in graph["edges"]}
    assert {"DEPENDS_ON", "HAS_SOURCE", "HAS_SCORECARD", "HAS_VULNERABILITY"}.issubset(edge_types)
