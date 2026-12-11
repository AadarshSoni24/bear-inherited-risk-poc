from __future__ import annotations

from typing import Any
from urllib.parse import quote

import requests

from .models import DependencyEdge, PackageRef, ScorecardSummary, VulnFinding

OSV_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "cargo": "crates.io",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
}


class BearDataClient:
    """Thin cached client for deps.dev, OpenSSF Scorecard, and OSV.dev public APIs."""

    def __init__(self, timeout: int = 12) -> None:
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "bear-inherited-risk-poc/0.1"})
        self._repo_cache: dict[PackageRef, str | None] = {}
        self._scorecard_cache: dict[str, ScorecardSummary | None] = {}

    def _get_json(self, url: str) -> dict[str, Any] | None:
        try:
            resp = self.session.get(url, timeout=self.timeout)
            if resp.status_code != 200:
                return None
            return resp.json()
        except (requests.RequestException, ValueError):
            return None

    def resolve_default_version(self, ecosystem: str, name: str) -> str | None:
        eco = ecosystem.lower()
        url = f"https://api.deps.dev/v3/systems/{quote(eco, safe='')}/packages/{quote(name, safe='')}"
        data = self._get_json(url)
        if not data:
            return None
        versions = data.get("versions", [])
        for entry in versions:
            if entry.get("isDefault"):
                return entry.get("versionKey", {}).get("version")
        if versions:
            return versions[-1].get("versionKey", {}).get("version")
        return None

    def get_dependencies(
        self, root: PackageRef
    ) -> tuple[list[tuple[PackageRef, str]], list[DependencyEdge]]:
        eco = root.ecosystem.lower()
        url = (
            f"https://api.deps.dev/v3/systems/{quote(eco, safe='')}"
            f"/packages/{quote(root.name, safe='')}/versions/{quote(root.version, safe='')}:dependencies"
        )
        data = self._get_json(url)
        if not data:
            return [], []

        raw_nodes = data.get("nodes", [])
        raw_edges = data.get("edges", [])

        idx_to_ref: dict[int, PackageRef] = {}
        deps: list[tuple[PackageRef, str]] = []
        seen_purls: set[str] = set()

        for idx, node in enumerate(raw_nodes):
            vk = node.get("versionKey", {})
            sys_name = str(vk.get("system", eco)).lower()
            pkg_name = vk.get("name", "")
            pkg_ver = vk.get("version", "")
            if not pkg_name or not pkg_ver:
                continue
            ref = PackageRef(ecosystem=sys_name, name=pkg_name, version=pkg_ver)
            idx_to_ref[idx] = ref
            relation = str(node.get("relation", "INDIRECT")).upper()
            if relation == "SELF" or idx == 0:
                continue
            if ref.purl not in seen_purls:
                seen_purls.add(ref.purl)
                deps.append((ref, relation))

        edges: list[DependencyEdge] = []
        for edge in raw_edges:
            src = idx_to_ref.get(edge.get("fromNode"))
            dst = idx_to_ref.get(edge.get("toNode"))
            if src and dst:
                edges.append(
                    DependencyEdge(
                        source_purl=src.purl,
                        target_purl=dst.purl,
                        relation="DEPENDS_ON",
                    )
                )

        return deps, edges

    def get_source_repo(self, ref: PackageRef) -> str | None:
        if ref in self._repo_cache:
            return self._repo_cache[ref]

        eco = ref.ecosystem.lower()
        url = (
            f"https://api.deps.dev/v3/systems/{quote(eco, safe='')}"
            f"/packages/{quote(ref.name, safe='')}/versions/{quote(ref.version, safe='')}"
        )
        data = self._get_json(url)
        repo_id: str | None = None
        if data:
            for rel in data.get("relatedProjects", []):
                if rel.get("relationType") == "SOURCE_REPO":
                    pid = rel.get("projectKey", {}).get("id")
                    if isinstance(pid, str) and pid:
                        repo_id = pid
                        break
            if repo_id is None:
                for rel in data.get("relatedProjects", []):
                    pid = rel.get("projectKey", {}).get("id")
                    if isinstance(pid, str) and "github.com/" in pid:
                        repo_id = pid
                        break

        self._repo_cache[ref] = repo_id
        return repo_id

    def get_scorecard(self, repo_id: str) -> ScorecardSummary | None:
        if repo_id in self._scorecard_cache:
            return self._scorecard_cache[repo_id]

        # Primary: deps.dev project endpoint
        deps_url = f"https://api.deps.dev/v3/projects/{quote(repo_id, safe='')}"
        data = self._get_json(deps_url)
        sc_block = (data or {}).get("scorecard")
        if sc_block and sc_block.get("overallScore") is not None:
            checks = {
                c["name"]: int(c["score"])
                for c in sc_block.get("checks", [])
                if "name" in c and isinstance(c.get("score"), (int, float))
            }
            summary = ScorecardSummary(
                repo_id=repo_id,
                overall_score=float(sc_block["overallScore"]),
                checks=checks,
                source="deps.dev",
            )
            self._scorecard_cache[repo_id] = summary
            return summary

        # Fallback: direct OpenSSF Scorecard API
        sc_url = f"https://api.scorecard.dev/projects/{repo_id}"
        sc_data = self._get_json(sc_url)
        if sc_data and sc_data.get("score") is not None:
            checks = {
                c["name"]: int(c["score"])
                for c in sc_data.get("checks", [])
                if "name" in c and isinstance(c.get("score"), (int, float))
            }
            summary = ScorecardSummary(
                repo_id=repo_id,
                overall_score=float(sc_data["score"]),
                checks=checks,
                source="api.scorecard.dev",
            )
            self._scorecard_cache[repo_id] = summary
            return summary

        self._scorecard_cache[repo_id] = None
        return None

    def query_osv_batch(self, refs: list[PackageRef]) -> dict[str, list[VulnFinding]]:
        """Query OSV.dev in chunks of 100 packages and map PURL -> vulnerabilities."""
        out: dict[str, list[VulnFinding]] = {r.purl: [] for r in refs}
        if not refs:
            return out

        unique_refs = list({r.purl: r for r in refs}.values())
        chunk_size = 100
        for i in range(0, len(unique_refs), chunk_size):
            chunk = unique_refs[i : i + chunk_size]
            queries = [
                {
                    "package": {
                        "name": r.name,
                        "ecosystem": OSV_ECOSYSTEM_MAP.get(r.ecosystem.lower(), r.ecosystem),
                    },
                    "version": r.version,
                }
                for r in chunk
            ]
            try:
                resp = self.session.post(
                    "https://api.osv.dev/v1/querybatch",
                    json={"queries": queries},
                    timeout=self.timeout,
                )
                if resp.status_code != 200:
                    continue
                results = resp.json().get("results", [])
                for ref, res in zip(chunk, results):
                    vulns = [
                        VulnFinding(vuln_id=v["id"], modified=v.get("modified", ""))
                        for v in res.get("vulns", [])
                        if "id" in v
                    ]
                    out[ref.purl] = vulns
            except (requests.RequestException, ValueError):
                continue

        return out
