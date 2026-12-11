from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from .models import DependencyEdge, PackageRef


def parse_purl(purl: str) -> PackageRef | None:
    """Parse a minimal Package URL (pkg:<type>/<name>@<version>) into a PackageRef."""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body or "@" not in body:
        return None
    eco, rest = body.split("/", 1)
    name_part, version = rest.rsplit("@", 1)
    name = unquote(name_part)
    eco_norm = "go" if eco.lower() == "golang" else eco.lower()
    if not name or not version:
        return None
    return PackageRef(ecosystem=eco_norm, name=name, version=unquote(version))


def _extract_purl_from_spdx_pkg(pkg: dict) -> PackageRef | None:
    for ext in pkg.get("externalRefs", []):
        if ext.get("referenceType") == "purl" and isinstance(ext.get("referenceLocator"), str):
            parsed = parse_purl(ext["referenceLocator"])
            if parsed:
                return parsed
    return None


def parse_syft_spdx_json(path: str | Path) -> tuple[PackageRef | None, list[tuple[PackageRef, str]], list[DependencyEdge]]:
    """
    Parse a Syft-generated SPDX 2.3 JSON SBOM file.
    Returns (root_ref, [(pkg_ref, relation)], edges).
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    packages_by_spdx_id: dict[str, PackageRef] = {}
    for pkg in data.get("packages", []):
        spdx_id = pkg.get("SPDXID")
        ref = _extract_purl_from_spdx_pkg(pkg)
        if spdx_id and ref:
            packages_by_spdx_id[spdx_id] = ref

    describes = data.get("documentDescribes", [])
    root_id = describes[0] if describes else None
    root_ref = packages_by_spdx_id.get(root_id) if root_id else None

    edges: list[DependencyEdge] = []
    direct_ids: set[str] = set()
    for rel in data.get("relationships", []):
        rel_type = rel.get("relationshipType")
        src_id = rel.get("spdxElementId")
        dst_id = rel.get("relatedSpdxElement")
        if rel_type == "DESCRIBES" and dst_id in packages_by_spdx_id and root_ref is None:
            root_id = dst_id
            root_ref = packages_by_spdx_id[dst_id]
        elif rel_type == "DEPENDS_ON" and src_id in packages_by_spdx_id and dst_id in packages_by_spdx_id:
            src_ref = packages_by_spdx_id[src_id]
            dst_ref = packages_by_spdx_id[dst_id]
            edges.append(
                DependencyEdge(
                    source_purl=src_ref.purl,
                    target_purl=dst_ref.purl,
                    relation="DEPENDS_ON",
                )
            )
            if root_id and src_id == root_id:
                direct_ids.add(dst_id)

    nodes: list[tuple[PackageRef, str]] = []
    for spdx_id, ref in packages_by_spdx_id.items():
        if root_id and spdx_id == root_id:
            continue
        relation = "DIRECT" if spdx_id in direct_ids else "INDIRECT"
        nodes.append((ref, relation))

    return root_ref, nodes, edges


def parse_cyclonedx_json(path: str | Path) -> tuple[PackageRef | None, list[tuple[PackageRef, str]], list[DependencyEdge]]:
    """
    Parse a Syft-generated CycloneDX JSON SBOM file.
    Returns (root_ref, [(pkg_ref, relation)], edges).
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    by_bom_ref: dict[str, PackageRef] = {}

    root_comp = data.get("metadata", {}).get("component", {})
    root_bom_ref = root_comp.get("bom-ref") or root_comp.get("purl")
    root_ref = parse_purl(root_comp.get("purl", "")) if root_comp.get("purl") else None
    if root_bom_ref and root_ref:
        by_bom_ref[root_bom_ref] = root_ref

    for comp in data.get("components", []):
        purl = comp.get("purl", "")
        ref = parse_purl(purl) if purl else None
        bom_ref = comp.get("bom-ref") or purl
        if bom_ref and ref:
            by_bom_ref[bom_ref] = ref

    edges: list[DependencyEdge] = []
    direct_refs: set[str] = set()
    for dep in data.get("dependencies", []):
        src_key = dep.get("ref")
        src_ref = by_bom_ref.get(src_key)
        if not src_ref:
            continue
        for dst_key in dep.get("dependsOn", []):
            dst_ref = by_bom_ref.get(dst_key)
            if not dst_ref:
                continue
            edges.append(
                DependencyEdge(
                    source_purl=src_ref.purl,
                    target_purl=dst_ref.purl,
                    relation="DEPENDS_ON",
                )
            )
            if root_bom_ref and src_key == root_bom_ref:
                direct_refs.add(dst_key)

    nodes: list[tuple[PackageRef, str]] = []
    for key, ref in by_bom_ref.items():
        if root_bom_ref and key == root_bom_ref:
            continue
        relation = "DIRECT" if key in direct_refs else "INDIRECT"
        nodes.append((ref, relation))

    return root_ref, nodes, edges


def load_syft_sbom(path: str | Path) -> tuple[PackageRef | None, list[tuple[PackageRef, str]], list[DependencyEdge]]:
    """Auto-detect SPDX vs CycloneDX JSON SBOM produced by Syft and parse it."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if "spdxVersion" in raw or "packages" in raw:
        return parse_syft_spdx_json(path)
    if raw.get("bomFormat") == "CycloneDX" or "components" in raw:
        return parse_cyclonedx_json(path)
    raise ValueError(f"Unsupported SBOM JSON format in {path}")
