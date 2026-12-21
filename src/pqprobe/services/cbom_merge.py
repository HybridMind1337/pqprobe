from __future__ import annotations

import copy
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pqprobe import __version__
from pqprobe.utils.fs import read_text_bounded


def _component_merge_key(comp: dict[str, Any]) -> tuple[str, ...]:
    """Compute a stable deduplication key across CBOMs from pqprobe and external tools."""
    cp = comp.get("cryptoProperties")
    if isinstance(cp, dict) and cp.get("assetType") == "algorithm":
        ap = cp.get("algorithmProperties") or {}
        primitive = str(ap.get("primitive") or "").strip().lower()
        name = str(comp.get("name") or "").strip().lower()
        param = str(ap.get("parameterSetIdentifier") or "").strip().lower()
        curve = str(ap.get("curve") or "").strip().lower()
        return ("algorithm", primitive, name, param, curve)

    bom_ref = str(comp.get("bom-ref") or "").strip()
    if bom_ref:
        return ("ref", bom_ref)

    return (
        "other",
        str(comp.get("type") or ""),
        str(comp.get("name") or "").strip().lower(),
    )


def _merge_occurrences(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    inc_occs = (incoming.get("evidence") or {}).get("occurrences") or []
    if not inc_occs:
        return

    evidence = target.setdefault("evidence", {})
    existing: list[dict[str, Any]] = evidence.setdefault("occurrences", [])
    seen = {json.dumps(item, sort_keys=True) for item in existing if isinstance(item, dict)}

    for item in inc_occs:
        if not isinstance(item, dict):
            continue
        sig = json.dumps(item, sort_keys=True)
        if sig not in seen:
            existing.append(copy.deepcopy(item))
            seen.add(sig)

    existing.sort(key=lambda o: (str(o.get("location") or ""), int(o.get("line") or 0)))


def _merge_properties(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    inc_props = incoming.get("properties") or []
    if not inc_props:
        return

    existing: list[dict[str, Any]] = target.setdefault("properties", [])
    seen = {(p.get("name"), p.get("value")) for p in existing if isinstance(p, dict)}
    for prop in inc_props:
        if not isinstance(prop, dict):
            continue
        key = (prop.get("name"), prop.get("value"))
        if key not in seen:
            existing.append(copy.deepcopy(prop))
            seen.add(key)


def _merge_crypto_properties(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    t_cp = target.get("cryptoProperties")
    i_cp = incoming.get("cryptoProperties")
    if not isinstance(t_cp, dict) or not isinstance(i_cp, dict):
        return

    if i_cp.get("oid") and not t_cp.get("oid"):
        t_cp["oid"] = i_cp["oid"]

    for subkey in (
        "algorithmProperties",
        "certificateProperties",
        "relatedCryptoMaterialProperties",
        "protocolProperties",
    ):
        t_sub = t_cp.get(subkey)
        i_sub = i_cp.get(subkey)
        if isinstance(t_sub, dict) and isinstance(i_sub, dict):
            for k, v in i_sub.items():
                if k == "cryptoRefArray" and isinstance(v, list):
                    merged_refs = sorted(set(t_sub.get(k, [])) | set(v))
                    t_sub[k] = merged_refs
                elif k == "cipherSuites" and isinstance(v, list):
                    existing_suites = t_sub.setdefault(k, [])
                    seen_names = {s.get("name") for s in existing_suites if isinstance(s, dict)}
                    for suite in v:
                        if isinstance(suite, dict) and suite.get("name") not in seen_names:
                            existing_suites.append(copy.deepcopy(suite))
                            seen_names.add(suite.get("name"))
                elif k not in t_sub or t_sub[k] is None:
                    t_sub[k] = copy.deepcopy(v)


def _rewrite_component_refs(comp: dict[str, Any], ref_map: dict[str, str]) -> None:
    cp = comp.get("cryptoProperties")
    if not isinstance(cp, dict):
        return

    certp = cp.get("certificateProperties")
    if isinstance(certp, dict):
        for field in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            if field in certp and certp[field] in ref_map:
                certp[field] = ref_map[certp[field]]

    matp = cp.get("relatedCryptoMaterialProperties")
    if isinstance(matp, dict) and "algorithmRef" in matp:
        if matp["algorithmRef"] in ref_map:
            matp["algorithmRef"] = ref_map[matp["algorithmRef"]]

    protop = cp.get("protocolProperties")
    if isinstance(protop, dict):
        if isinstance(protop.get("cryptoRefArray"), list):
            protop["cryptoRefArray"] = sorted({ref_map.get(r, r) for r in protop["cryptoRefArray"]})
        if isinstance(protop.get("cipherSuites"), list):
            for suite in protop["cipherSuites"]:
                if isinstance(suite, dict) and isinstance(suite.get("algorithms"), list):
                    suite["algorithms"] = sorted({ref_map.get(r, r) for r in suite["algorithms"]})


def _collect_tools(doc: dict[str, Any]) -> list[dict[str, Any]]:
    meta = doc.get("metadata") or {}
    tools = meta.get("tools")
    found: list[dict[str, Any]] = []
    if isinstance(tools, dict) and isinstance(tools.get("components"), list):
        for item in tools["components"]:
            if isinstance(item, dict) and item.get("name"):
                found.append(copy.deepcopy(item))
    elif isinstance(tools, list):
        for item in tools:
            if isinstance(item, dict) and item.get("name"):
                found.append(
                    {
                        "type": "application",
                        "name": item["name"],
                        "version": item.get("version", ""),
                    }
                )
    return found


def merge_cboms(
    documents: list[dict[str, Any]],
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Merge multiple CycloneDX 1.6 CBOM documents with clean deduplication and ref rewriting."""
    if not documents:
        raise ValueError("at least one CBOM document is required")

    merged_by_key: dict[tuple[str, ...], dict[str, Any]] = {}
    ref_map: dict[str, str] = {}
    raw_deps: list[dict[str, Any]] = []
    tool_components: list[dict[str, Any]] = []
    seen_tools: set[tuple[str, str]] = set()
    source_serials: list[str] = []

    for idx, doc in enumerate(documents):
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
            raise ValueError(f"input #{idx + 1} is not a CycloneDX JSON document")
        comps = doc.get("components")
        if not isinstance(comps, list):
            raise ValueError(f"input #{idx + 1} is missing a 'components' array")

        if doc.get("serialNumber"):
            source_serials.append(str(doc["serialNumber"]))

        for tool in _collect_tools(doc):
            tkey = (str(tool.get("name") or ""), str(tool.get("version") or ""))
            if tkey not in seen_tools:
                tool_components.append(tool)
                seen_tools.add(tkey)

        for comp in comps:
            if not isinstance(comp, dict):
                continue
            key = _component_merge_key(comp)
            inc_ref = str(comp.get("bom-ref") or "").strip()

            if key in merged_by_key:
                existing = merged_by_key[key]
                canon_ref = str(existing.get("bom-ref") or "")
                if inc_ref and canon_ref and inc_ref != canon_ref:
                    ref_map[inc_ref] = canon_ref
                _merge_occurrences(existing, comp)
                _merge_properties(existing, comp)
                _merge_crypto_properties(existing, comp)
            else:
                cloned = copy.deepcopy(comp)
                if not cloned.get("bom-ref"):
                    cloned["bom-ref"] = f"crypto-{uuid.uuid4().hex[:16]}"
                merged_by_key[key] = cloned
                if inc_ref:
                    ref_map[inc_ref] = str(cloned["bom-ref"])

        for dep in doc.get("dependencies") or []:
            if isinstance(dep, dict) and dep.get("ref"):
                raw_deps.append(dep)

    # Ensure pqprobe is listed among tools
    if ("pqprobe", tool_version) not in seen_tools:
        tool_components.append({"type": "application", "name": "pqprobe", "version": tool_version})

    components = list(merged_by_key.values())
    valid_refs = {str(c["bom-ref"]) for c in components}

    for comp in components:
        _rewrite_component_refs(comp, ref_map)

    dep_map: dict[str, set[str]] = {}
    for dep in raw_deps:
        src = ref_map.get(str(dep["ref"]), str(dep["ref"]))
        if src not in valid_refs:
            continue
        targets = dep_map.setdefault(src, set())
        for t in dep.get("dependsOn") or []:
            mapped = ref_map.get(str(t), str(t))
            if mapped in valid_refs and mapped != src:
                targets.add(mapped)

    dependencies = [
        {"ref": ref, "dependsOn": sorted(targets)}
        for ref, targets in sorted(dep_map.items())
        if targets
    ]

    meta_props: list[dict[str, str]] = [
        {"name": "pqprobe:merged-sources", "value": str(len(documents))},
    ]
    for serial in source_serials:
        meta_props.append({"name": "pqprobe:source-serial", "value": serial})

    merged: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": tool_components},
            "properties": meta_props,
        },
        "components": components,
    }
    if dependencies:
        merged["dependencies"] = dependencies
    return merged


def merge_cbom_files(paths: list[Path], tool_version: str = __version__) -> dict[str, Any]:
    docs: list[dict[str, Any]] = []
    for path in paths:
        text = read_text_bounded(path, max_bytes=16 * 1024 * 1024)
        if text is None:
            raise FileNotFoundError(f"cannot read CBOM file: {path}")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {path}: {exc}") from exc
        docs.append(parsed)
    return merge_cboms(docs, tool_version=tool_version)
