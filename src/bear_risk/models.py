from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PackageRef:
    ecosystem: str  # normalized lowercase: npm, pypi, cargo, golang, etc.
    name: str
    version: str

    @property
    def purl(self) -> str:
        eco_map = {
            "npm": "npm",
            "pypi": "pypi",
            "cargo": "cargo",
            "go": "golang",
            "golang": "golang",
            "maven": "maven",
            "nuget": "nuget",
        }
        purl_type = eco_map.get(self.ecosystem.lower(), self.ecosystem.lower())
        return f"pkg:{purl_type}/{self.name}@{self.version}"


@dataclass
class ScorecardSummary:
    repo_id: str
    overall_score: float
    checks: dict[str, int] = field(default_factory=dict)  # check_name -> score (0..10 or -1)
    source: str = "deps.dev"


@dataclass
class VulnFinding:
    vuln_id: str
    modified: str = ""


@dataclass
class PackageNode:
    ref: PackageRef
    relation: str  # SELF, DIRECT, INDIRECT
    repo_id: str | None = None
    scorecard: ScorecardSummary | None = None
    vulnerabilities: list[VulnFinding] = field(default_factory=list)
    is_weak: bool = False
    weak_reasons: list[str] = field(default_factory=list)


@dataclass
class DependencyEdge:
    source_purl: str
    target_purl: str
    relation: str  # DEPENDS_ON


@dataclass
class ProjectAnalysis:
    root: PackageNode
    dependencies: list[PackageNode]
    edges: list[DependencyEdge]
    is_well_scored_root: bool
    has_weak_dependency: bool
    weak_dependency_count: int
    vulnerable_dependency_count: int
    min_dependency_scorecard: float | None
    scorecard_gap: float | None  # root_score - min_dependency_scorecard
