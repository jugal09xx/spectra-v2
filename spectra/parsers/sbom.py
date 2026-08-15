from __future__ import annotations

from collections import Counter
from typing import Any

from spectra.utils import OS_ECOS, eco_from_purl, eco_norm


def _scan_method(has_container: bool, eco_counts: dict[str, int]) -> str:
    if has_container or OS_ECOS.intersection(eco_counts):
        return "image"
    return "source"


def parse_sbom(cdx: dict[str, Any] | None, spdx: dict[str, Any] | None) -> tuple[int, str, dict[str, int]]:
    if isinstance(cdx, dict) and isinstance(cdx.get("components"), list):
        counts: Counter[str] = Counter()
        has_container = False
        for component in cdx["components"]:
            if not isinstance(component, dict):
                continue
            ctype = str(component.get("type") or "")
            if ctype == "container":
                has_container = True
            eco = eco_from_purl(component.get("purl")) or eco_from_purl(component.get("bom-ref")) or eco_norm(ctype)
            if eco and eco not in {"library", "application", "framework", "file", "container"}:
                counts[eco] += 1
        eco_counts = dict(sorted(counts.items()))
        return len(cdx["components"]), _scan_method(has_container, eco_counts), eco_counts

    if isinstance(spdx, dict) and isinstance(spdx.get("packages"), list):
        counts = Counter()
        for package in spdx["packages"]:
            if not isinstance(package, dict):
                continue
            refs = package.get("externalRefs")
            if not isinstance(refs, list):
                continue
            for ref in refs:
                if not isinstance(ref, dict):
                    continue
                locator = ref.get("referenceLocator")
                eco = eco_from_purl(locator)
                if eco:
                    counts[eco] += 1
                    break
        eco_counts = dict(sorted(counts.items()))
        return len(spdx["packages"]), _scan_method(False, eco_counts), eco_counts

    return 0, "source", {}
