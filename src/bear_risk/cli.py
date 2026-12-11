from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import (
    analyze_project_graph,
    build_guac_style_graph,
    render_markdown_report,
    serialize_dataset,
    summarize_ecosystem_findings,
)
from .clients import BearDataClient
from .models import DependencyEdge, PackageRef, ProjectAnalysis
from .sbom import load_syft_sbom


def analyze_targets(
    targets_path: Path | None,
    sbom_paths: list[Path],
    output_dir: Path,
    client: BearDataClient | None = None,
) -> dict:
    client = client or BearDataClient()
    raw_graphs: list[tuple[PackageRef, list[tuple[PackageRef, str]], list[DependencyEdge]]] = []

    if targets_path and targets_path.exists():
        targets = json.loads(targets_path.read_text(encoding="utf-8"))
        for entry in targets:
            eco = entry["ecosystem"].lower()
            name = entry["name"]
            version = entry.get("version") or client.resolve_default_version(eco, name)
            if not version:
                print(f"[warn] Could not resolve version for {eco}:{name}, skipping.")
                continue
            root_ref = PackageRef(ecosystem=eco, name=name, version=version)
            deps, edges = client.get_dependencies(root_ref)
            raw_graphs.append((root_ref, deps, edges))

    for sbom_path in sbom_paths:
        root_ref, deps, edges = load_syft_sbom(sbom_path)
        if not root_ref:
            print(f"[warn] Could not identify root package in SBOM {sbom_path}, skipping.")
            continue
        raw_graphs.append((root_ref, deps, edges))

    # Collect all unique PackageRefs to batch OSV queries and cache Scorecard lookups
    all_refs: list[PackageRef] = []
    for root_ref, deps, _ in raw_graphs:
        all_refs.append(root_ref)
        all_refs.extend(d_ref for d_ref, _ in deps)
    unique_refs = list({r.purl: r for r in all_refs}.values())

    print(f"[info] Resolving source repos & Scorecards for {len(unique_refs)} unique package versions...")
    repo_lookup = {r: client.get_source_repo(r) for r in unique_refs}

    unique_repos = {repo for repo in repo_lookup.values() if repo}
    scorecard_lookup = {repo: client.get_scorecard(repo) for repo in unique_repos}

    print(f"[info] Batch querying OSV.dev for {len(unique_refs)} packages...")
    osv_lookup = client.query_osv_batch(unique_refs)

    analyses: list[ProjectAnalysis] = [
        analyze_project_graph(
            root_ref=root_ref,
            dep_items=deps,
            edges=edges,
            repo_lookup=repo_lookup,
            scorecard_lookup=scorecard_lookup,
            osv_lookup=osv_lookup,
        )
        for root_ref, deps, edges in raw_graphs
    ]

    summary = summarize_ecosystem_findings(analyses)
    dataset = serialize_dataset(analyses, summary)
    graph = build_guac_style_graph(analyses)
    report_md = render_markdown_report(analyses, summary)

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "dataset.json").write_text(json.dumps(dataset, indent=2), encoding="utf-8")
    (output_dir / "guac_graph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
    (output_dir / "report.md").write_text(report_md, encoding="utf-8")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="BEAR PoC: Analyze inherited supply-chain risk across dependency trees."
    )
    parser.add_argument(
        "--targets",
        type=Path,
        default=None,
        help="Path to JSON array of {ecosystem, name, version?} targets.",
    )
    parser.add_argument(
        "--sbom",
        type=Path,
        nargs="*",
        default=[],
        help="One or more Syft SPDX/CycloneDX JSON SBOM files.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("results"),
        help="Output directory for dataset.json, guac_graph.json, and report.md.",
    )
    args = parser.parse_args()

    if not args.targets and not args.sbom:
        parser.error("Provide at least --targets or --sbom.")

    summary = analyze_targets(args.targets, args.sbom, args.out)
    print(f"[done] Analyzed {summary['total_projects_analyzed']} projects.")
    print(f"       Q2 well-scored roots with weak deps: {summary['q2_inherited_risk_summary']}")


if __name__ == "__main__":
    main()
