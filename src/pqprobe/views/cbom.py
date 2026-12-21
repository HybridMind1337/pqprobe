from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from pqprobe.models.crypto import CryptoAsset
from pqprobe.models.enums import AssetKind
from pqprobe.models.report import ScanReport

_ASSET_TYPE_MAP: dict[AssetKind, str] = {
    AssetKind.KEY_EXCHANGE: "algorithm",
    AssetKind.CIPHER: "algorithm",
    AssetKind.SIGNATURE: "algorithm",
    AssetKind.PUBLIC_KEY: "related-crypto-material",
    AssetKind.CERTIFICATE: "certificate",
    AssetKind.PROTOCOL: "protocol",
    AssetKind.VPN_TUNNEL: "protocol",
}


def _bom_ref(asset: CryptoAsset) -> str:
    raw = f"{asset.kind.value}|{asset.name}|{asset.location}|{asset.key_bits}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"crypto-{digest}"


def _asset_to_component(asset: CryptoAsset) -> dict[str, Any]:
    cdx_type = _ASSET_TYPE_MAP.get(asset.kind, "algorithm")
    crypto_props: dict[str, Any] = {"assetType": cdx_type}

    if cdx_type == "algorithm":
        alg_props: dict[str, Any] = {
            "primitive": asset.primitive,
            "nistQuantumSecurityLevel": asset.nist_level,
        }
        if asset.key_bits:
            alg_props["parameterSetIdentifier"] = str(asset.key_bits)
        crypto_props["algorithmProperties"] = alg_props
    elif cdx_type == "certificate":
        cert_props: dict[str, Any] = {}
        if asset.details.get("subject"):
            cert_props["subjectName"] = asset.details["subject"]
        if asset.details.get("issuer"):
            cert_props["issuerName"] = asset.details["issuer"]
        if asset.details.get("not_before"):
            cert_props["notValidBefore"] = asset.details["not_before"]
        if asset.details.get("not_after"):
            cert_props["notValidAfter"] = asset.details["not_after"]
        if asset.details.get("signature_algorithm"):
            cert_props["signatureAlgorithmRef"] = asset.details["signature_algorithm"]
        crypto_props["certificateProperties"] = cert_props
    elif cdx_type == "related-crypto-material":
        mat_props: dict[str, Any] = {"type": "public-key"}
        if asset.key_bits:
            mat_props["size"] = asset.key_bits
        crypto_props["relatedCryptoMaterialProperties"] = mat_props
    elif cdx_type == "protocol":
        proto_props: dict[str, Any] = {"type": asset.family.lower()}
        parts = asset.name.split()
        if len(parts) >= 2 and parts[-1][0].isdigit():
            proto_props["version"] = parts[-1]
        crypto_props["protocolProperties"] = proto_props

    if asset.oid:
        crypto_props["oid"] = asset.oid

    properties = [
        {"name": "pqprobe:quantum-status", "value": asset.status.value},
        {"name": "pqprobe:location", "value": asset.location},
        {"name": "pqprobe:family", "value": asset.family},
    ]
    if asset.standard:
        properties.append({"name": "pqprobe:standard", "value": asset.standard})

    return {
        "type": "cryptographic-asset",
        "bom-ref": _bom_ref(asset),
        "name": asset.name,
        "cryptoProperties": crypto_props,
        "properties": properties,
    }


def render_cbom(report: ScanReport) -> str:
    """Render a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document."""
    components: list[dict[str, Any]] = []
    seen_refs: set[str] = set()

    for res in report.results:
        for asset in res.assets:
            ref = _bom_ref(asset)
            if ref in seen_refs:
                continue
            seen_refs.add(ref)
            components.append(_asset_to_component(asset))

    cbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqprobe",
                        "version": report.tool_version,
                    }
                ]
            },
            "properties": [
                {"name": "pqprobe:overall-score", "value": str(report.overall_score)},
            ],
        },
        "components": components,
    }
    return json.dumps(cbom, indent=2)
