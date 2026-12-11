from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
from typing import Any

from .models import (
    DependencyEdge,
    PackageNode,
    PackageRef,
    ProjectAnalysis,
    ScorecardSummary,
    VulnFinding,
)


def evaluate_node_weakness(
    node: PackageNode, weak_scorecard_threshold: float = 5.0
) -> PackageNode:
    reasons: list[str] = []
    if node.scorecard is not None and node.scorecard.overall_score < weak_scorecard_threshold:
        reasons.append(
            f"low_scorecard ({node.scorecard.overall_score:.1f} < {weak_scorecard_threshold:.1f})"
        )
    if node.vulnerabilities:
        reasons.append(f"known_osv_vulns ({len(node.vulnerabilities)})")
    node.is_weak = len(reasons) > 0
    node.weak_reasons = reasons
    return node


def analyze_project_graph(
    root_ref: PackageRef,
    dep_items: list[tuple[PackageRef, str]],
    edges: list[DependencyEdge],
    repo_lookup: dict[PackageRef, str | None],
    scorecard_lookup: dict[str, ScorecardSummary | None],
    osv_lookup: dict[str, list[VulnFinding]],
    well_scored_threshold: float = 7.0,
    weak_scorecard_threshold: float = 5.0,
) -> ProjectAnalysis:
    root_repo = repo_lookup.get(root_ref)
    root_sc = scorecard_lookup.get(root_repo) if root_repo else None
    root_node = evaluate_node_weakness(
        PackageNode(
            ref=root_ref,
            relation="SELF",
            repo_id=root_repo,
            scorecard=root_sc,
            vulnerabilities=osv_lookup.get(root_ref.purl, []),
        ),
        weak_scorecard_threshold=weak_scorecard_threshold,
    )

    dep_nodes: list[PackageNode] = []
    for dep_ref, relation in dep_items:
        dep_repo = repo_lookup.get(dep_ref)
        dep_sc = scorecard_lookup.get(dep_repo) if dep_repo else None
        node = evaluate_node_weakness(
            PackageNode(
                ref=dep_ref,
                relation=relation,
                repo_id=dep_repo,
                scorecard=dep_sc,
                vulnerabilities=osv_lookup.get(dep_ref.purl, []),
            ),
            weak_scorecard_threshold=weak_scorecard_threshold,
        )
        dep_nodes.append(node)

    dep_scores = [
        d.scorecard.overall_score for d in dep_nodes if d.scorecard is not None
    ]
    min_dep_score = min(dep_scores) if dep_scores else None

    is_well_scored_root = (
        root_node.scorecard is not None
        and root_node.scorecard.overall_score >= well_scored_threshold
    )
    weak_deps = [d for d in dep_nodes if d.is_weak]
    vuln_deps = [d for d in dep_nodes if d.vulnerabilities]

    gap: float | None = None
    if root_node.scorecard is not None and min_dep_score is not None:
        gap = round(root_node.scorecard.overall_score - min_dep_score, 2)

    return ProjectAnalysis(
        root=root_node,
        dependencies=dep_nodes,
        edges=edges,
        is_well_scored_root=is_well_scored_root,
        has_weak_dependency=len(weak_deps) > 0,
        weak_dependency_count=len(weak_deps),
        vulnerable_dependency_count=len(vuln_deps),
        min_dependency_scorecard=min_dep_score,
        scorecard_gap=gap,
    )


def summarize_ecosystem_findings(
    analyses: list[ProjectAnalysis],
    well_scored_threshold: float = 7.0,
    weak_scorecard_threshold: float = 5.0,
) -> dict[str, Any]:
    """
    Answer the three BEAR research questions across all analyzed project trees:
    1. Which OpenSSF Scorecard checks fail most often?
    2. How often do well-scored projects depend on weak packages?
    3. Whether many projects rely on the same few weak packages?
    """
    # Q1: Aggregate Scorecard check performance across unique evaluated GitHub repos
    seen_repos: dict[str, ScorecardSummary] = {}
    for proj in analyses:
        for node in [proj.root, *proj.dependencies]:
            if node.scorecard and node.repo_id not in seen_repos:
                seen_repos[node.repo_id] = node.scorecard

    check_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"evaluated": 0, "failed_lt5": 0, "zero_score": 0, "score_sum": 0}
    )
    for sc in seen_repos.values():
        for check_name, score in sc.checks.items():
            if score < 0:  # -1 indicates check not applicable/error in Scorecard
                continue
            stat = check_stats[check_name]
            stat["evaluated"] += 1
            stat["score_sum"] += score
            if score < 5:
                stat["failed_lt5"] += 1
            if score == 0:
                stat["zero_score"] += 1

    failing_checks = []
    for name, s in check_stats.items():
        if s["evaluated"] == 0:
            continue
        failing_checks.append(
            {
                "check": name,
                "evaluated_repos": s["evaluated"],
                "failed_lt5": s["failed_lt5"],
                "zero_score": s["zero_score"],
                "failure_rate_pct": round((s["failed_lt5"] / s["evaluated"]) * 100, 1),
                "avg_score": round(s["score_sum"] / s["evaluated"], 2),
            }
        )
    failing_checks.sort(
        key=lambda x: (-x["failure_rate_pct"], -x["failed_lt5"], x["avg_score"])
    )

    # Q2: Well-scored roots depending on weak packages
    well_scored_projects = [p for p in analyses if p.is_well_scored_root]
    well_scored_with_weak = [p for p in well_scored_projects if p.has_weak_dependency]
    gaps = [p.scorecard_gap for p in well_scored_with_weak if p.scorecard_gap is not None]

    # Q3: Shared weak packages across independent root projects
    weak_dependents_by_pkg: dict[str, dict[str, Any]] = {}
    for proj in analyses:
        root_id = proj.root.ref.purl
        for dep in proj.dependencies:
            if not dep.is_weak:
                continue
            pkg_key = f"{dep.ref.ecosystem}:{dep.ref.name}"
            entry = weak_dependents_by_pkg.setdefault(
                pkg_key,
                {
                    "package": pkg_key,
                    "sample_version": dep.ref.version,
                    "repo_id": dep.repo_id,
                    "scorecard": dep.scorecard.overall_score if dep.scorecard else None,
                    "osv_vulns": sorted({v.vuln_id for v in dep.vulnerabilities}),
                    "reasons": set(),
                    "dependent_roots": set(),
                },
            )
            entry["reasons"].update(dep.weak_reasons)
            entry["dependent_roots"].add(root_id)

    shared_weak = []
    for entry in weak_dependents_by_pkg.values():
        roots_list = sorted(entry["dependent_roots"])
        shared_weak.append(
            {
                "package": entry["package"],
                "sample_version": entry["sample_version"],
                "repo_id": entry["repo_id"],
                "scorecard": entry["scorecard"],
                "osv_vuln_count": len(entry["osv_vulns"]),
                "osv_vulns": entry["osv_vulns"][:5],
                "reasons": sorted(entry["reasons"]),
                "dependent_project_count": len(roots_list),
                "dependent_projects": roots_list,
            }
        )
    shared_weak.sort(
        key=lambda x: (-x["dependent_project_count"], -x["osv_vuln_count"], x["package"])
    )

    return {
        "thresholds": {
            "well_scored_root_min": well_scored_threshold,
            "weak_dependency_scorecard_lt": weak_scorecard_threshold,
        },
        "total_projects_analyzed": len(analyses),
        "unique_github_repos_scored": len(seen_repos),
        "q1_most_failing_scorecard_checks": failing_checks,
        "q2_inherited_risk_summary": {
            "well_scored_roots_count": len(well_scored_projects),
            "well_scored_with_weak_deps_count": len(well_scored_with_weak),
            "pct_well_scored_with_weak_deps": round(
                (len(well_scored_with_weak) / len(well_scored_projects)) * 100, 1
            )
            if well_scored_projects
            else 0.0,
            "avg_scorecard_gap": round(sum(gaps) / len(gaps), 2) if gaps else None,
            "max_scorecard_gap": max(gaps) if gaps else None,
        },
        "q3_shared_weak_packages": shared_weak,
    }


def build_guac_style_graph(analyses: list[ProjectAnalysis]) -> dict[str, Any]:
    """Emit a GUAC-inspired normalized node/edge graph for downstream querying."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_edge(src: str, dst: str, rel: str) -> None:
        key = (src, dst, rel)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"from": src, "to": dst, "type": rel})

    for proj in analyses:
        for pkg_node in [proj.root, *proj.dependencies]:
            pid = pkg_node.ref.purl
            nodes[pid] = {
                "id": pid,
                "kind": "Package",
                "ecosystem": pkg_node.ref.ecosystem,
                "name": pkg_node.ref.name,
                "version": pkg_node.ref.version,
                "is_weak": pkg_node.is_weak,
            }
            if pkg_node.repo_id:
                rid = f"repo:{pkg_node.repo_id}"
                nodes[rid] = {"id": rid, "kind": "SourceRepo", "repo_id": pkg_node.repo_id}
                add_edge(pid, rid, "HAS_SOURCE")
                if pkg_node.scorecard:
                    sid = f"scorecard:{pkg_node.repo_id}"
                    nodes[sid] = {
                        "id": sid,
                        "kind": "Scorecard",
                        "overall_score": pkg_node.scorecard.overall_score,
                    }
                    add_edge(rid, sid, "HAS_SCORECARD")
            for vuln in pkg_node.vulnerabilities:
                vid = f"vuln:{vuln.vuln_id}"
                nodes[vid] = {"id": vid, "kind": "Vulnerability", "vuln_id": vuln.vuln_id}
                add_edge(pid, vid, "HAS_VULNERABILITY")

        for e in proj.edges:
            add_edge(e.source_purl, e.target_purl, e.relation)

    return {"nodes": list(nodes.values()), "edges": edges}


def render_markdown_report(
    analyses: list[ProjectAnalysis], summary: dict[str, Any]
) -> str:
    q2 = summary["q2_inherited_risk_summary"]
    lines = [
        "# Inherited Supply Chain Risk Analysis (BEAR PoC Report)",
        "",
        f"- **Projects analyzed:** {summary['total_projects_analyzed']}",
        f"- **Unique GitHub repositories with Scorecard data:** {summary['unique_github_repos_scored']}",
        f"- **Thresholds:** Well-scored root >= `{summary['thresholds']['well_scored_root_min']}` | Weak dependency = Scorecard < `{summary['thresholds']['weak_dependency_scorecard_lt']}` OR >= 1 OSV vulnerability",
        "",
        "## Per-Project Dependency Tree Overview",
        "",
        "| Root Package | Root Scorecard | Resolved Deps | Weak Deps | Vuln Deps | Min Dep Scorecard | Scorecard Gap |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for p in analyses:
        r_sc = f"{p.root.scorecard.overall_score:.1f}" if p.root.scorecard else "N/A"
        min_sc = f"{p.min_dependency_scorecard:.1f}" if p.min_dependency_scorecard is not None else "N/A"
        gap = f"{p.scorecard_gap:+.1f}" if p.scorecard_gap is not None else "N/A"
        lines.append(
            f"| `{p.root.ref.purl}` | {r_sc} | {len(p.dependencies)} | {p.weak_dependency_count} | {p.vulnerable_dependency_count} | {min_sc} | {gap} |"
        )

    lines.extend([
        "",
        "## Q1: Which OpenSSF Scorecard Checks Fail Most Often?",
        "",
        "| Scorecard Check | Evaluated Repos | Failed (<5/10) | Zero (0/10) | Failure Rate | Avg Score |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for c in summary["q1_most_failing_scorecard_checks"][:10]:
        lines.append(
            f"| `{c['check']}` | {c['evaluated_repos']} | {c['failed_lt5']} | {c['zero_score']} | {c['failure_rate_pct']}% | {c['avg_score']} |"
        )

    lines.extend([
        "",
        "## Q2: How Often Do Well-Scored Projects Depend on Weak Packages?",
        "",
        f"- **Well-scored roots (>= {summary['thresholds']['well_scored_root_min']}):** {q2['well_scored_roots_count']}",
        f"- **Well-scored roots with >= 1 weak dependency:** {q2['well_scored_with_weak_deps_count']} (**{q2['pct_well_scored_with_weak_deps']}%**)",
        f"- **Average Scorecard gap (root - weakest dep):** {q2['avg_scorecard_gap']} | **Max gap:** {q2['max_scorecard_gap']}",
        "",
        "## Q3: Shared Weak Packages Across Multiple Projects",
        "",
        "| Package | Dependents Count | Scorecard | OSV Vulns | Reasons |",
        "|---|---:|---:|---:|---|",
    ])
    for w in summary["q3_shared_weak_packages"][:15]:
        sc = f"{w['scorecard']:.1f}" if w["scorecard"] is not None else "N/A"
        lines.append(
            f"| `{w['package']}` (`{w['sample_version']}`) | {w['dependent_project_count']} | {sc} | {w['osv_vuln_count']} | {', '.join(w['reasons'])} |"
        )

    lines.append("")
    return "\n".join(lines)


def serialize_dataset(analyses: list[ProjectAnalysis], summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "summary": summary,
        "projects": [
            {
                "root": asdict(p.root),
                "is_well_scored_root": p.is_well_scored_root,
                "has_weak_dependency": p.has_weak_dependency,
                "weak_dependency_count": p.weak_dependency_count,
                "vulnerable_dependency_count": p.vulnerable_dependency_count,
                "min_dependency_scorecard": p.min_dependency_scorecard,
                "scorecard_gap": p.scorecard_gap,
                "dependencies": [asdict(d) for d in p.dependencies],
            }
            for p in analyses
        ],
    }
