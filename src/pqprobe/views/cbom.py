from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from pqprobe.models.crypto import CryptoAsset
from pqprobe.models.enums import AssetKind, QuantumStatus
from pqprobe.models.report import ScanReport
from pqprobe.utils.registry import classify_signature_oid

_CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"

_ASSET_TYPE_MAP: dict[AssetKind, str] = {
    AssetKind.KEY_EXCHANGE: "algorithm",
    AssetKind.CIPHER: "algorithm",
    AssetKind.MAC: "algorithm",
    AssetKind.SIGNATURE: "algorithm",
    AssetKind.PUBLIC_KEY: "related-crypto-material",
    AssetKind.CERTIFICATE: "certificate",
    AssetKind.PROTOCOL: "protocol",
    AssetKind.VPN_TUNNEL: "protocol",
}

_VALID_PRIMITIVES: frozenset[str] = frozenset(
    {
        "drbg",
        "mac",
        "block-cipher",
        "stream-cipher",
        "signature",
        "hash",
        "pke",
        "xof",
        "kdf",
        "key-agree",
        "kem",
        "ae",
        "combiner",
        "other",
        "unknown",
    }
)

_VALID_PROTOCOL_TYPES: frozenset[str] = frozenset(
    {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
)

_CRYPTO_FUNCTIONS: dict[str, list[str]] = {
    "kem": ["encapsulate", "decapsulate"],
    "key-agree": ["keyderive"],
    "signature": ["sign", "verify"],
    "ae": ["encrypt", "decrypt"],
    "block-cipher": ["encrypt", "decrypt"],
    "stream-cipher": ["encrypt", "decrypt"],
    "hash": ["digest"],
    "mac": ["tag"],
}

_DH_GROUP_BITS: dict[str, str] = {
    "group18": "8192",
    "group17": "6144",
    "group16": "4096",
    "group15": "3072",
    "group14": "2048",
    "group1": "1024",
}

_FFDHE_RE = re.compile(r"ffdhe(\d{3,4})\b", re.IGNORECASE)
_RSA_BITS_RE = re.compile(r"rsa[-_ ]?(\d{3,4})\b", re.IGNORECASE)
_MLDSA_RE = re.compile(r"ml-?dsa[-_]?(\d{2})\b", re.IGNORECASE)
_SLHDSA_RE = re.compile(r"\b(128|192|256)[sf]\b", re.IGNORECASE)


def _normalize_curve(raw: str | None) -> str | None:
    if not raw:
        return None
    low = raw.strip().lower()
    if "ed25519" in low or "edwards25519" in low:
        return "edwards25519"
    if "ed448" in low or "edwards448" in low:
        return "edwards448"
    if "x25519" in low or "curve25519" in low:
        return "curve25519"
    if "x448" in low or "curve448" in low:
        return "curve448"
    if any(tok in low for tok in ("secp256r1", "prime256v1", "nistp256", "p-256", "p256")):
        return "secp256r1"
    if any(tok in low for tok in ("secp384r1", "nistp384", "p-384", "p384")):
        return "secp384r1"
    if any(tok in low for tok in ("secp521r1", "nistp521", "p-521", "p521")):
        return "secp521r1"
    if "secp256k1" in low:
        return "secp256k1"
    return None


def _infer_curve(name: str, details: dict[str, Any] | None = None) -> str | None:
    if details and details.get("curve"):
        norm = _normalize_curve(str(details["curve"]))
        if norm:
            return norm
    return _normalize_curve(name)


def _infer_parameter_set(name: str, key_bits: int | None = None, curve: str | None = None) -> str | None:
    low = name.strip().lower()

    if "mlkem" in low or "ml-kem" in low or "kyber" in low:
        if "1024" in low:
            return "1024"
        if "768" in low:
            return "768"
        if "512" in low:
            return "512"

    if "sntrup761" in low:
        return "761"

    m_mldsa = _MLDSA_RE.search(low)
    if m_mldsa:
        return m_mldsa.group(1)

    if "slh-dsa" in low or "sphincs" in low:
        m_slh = _SLHDSA_RE.search(low)
        if m_slh:
            return m_slh.group(0).lower()

    if any(tok in low for tok in ("aes_256", "aes-256", "aes256", "chacha20")):
        return "256"
    if any(tok in low for tok in ("aes_192", "aes-192", "aes192")):
        return "192"
    if any(tok in low for tok in ("aes_128", "aes-128", "aes128", "camellia_128")):
        return "128"
    if "3des" in low:
        return "168"
    if "des-cbc" in low:
        return "56"

    m_ffdhe = _FFDHE_RE.search(low)
    if m_ffdhe:
        return m_ffdhe.group(1)

    for grp, bits in _DH_GROUP_BITS.items():
        if grp in low:
            return bits

    if "hmac" in low or "umac" in low:
        if any(tok in low for tok in ("sha2-512", "sha512")):
            return "512"
        if any(tok in low for tok in ("sha2-256", "sha256")):
            return "256"
        if "umac-128" in low:
            return "128"
        if "umac-64" in low:
            return "64"

    m_rsa = _RSA_BITS_RE.search(low)
    if m_rsa:
        return m_rsa.group(1)

    # Pure elliptic-curve algorithms identify their parameters via `curve`; avoid splitting
    # live-probed (key_bits=None) and on-disk (key_bits=256) entries into separate bom-refs.
    if curve is not None:
        return None

    if key_bits:
        return str(key_bits)

    return None


def _infer_mode(name: str, primitive: str) -> str | None:
    if primitive not in ("ae", "block-cipher"):
        return None
    low = name.strip().lower()
    if "chacha20" in low:
        return None
    for mode in ("gcm", "ccm", "cbc", "ctr", "ecb", "cfb", "ofb"):
        if re.search(rf"(?:^|[-_]){mode}(?:$|[-_@])", low):
            return mode
    return None


def _infer_classical_security_level(
    name: str,
    primitive: str,
    status: QuantumStatus,
    param_set: str | None,
    curve: str | None,
) -> int | None:
    low = name.strip().lower()
    if status == QuantumStatus.BROKEN:
        if any(tok in low for tok in ("md5", "null", "export", "rc4", "arcfour", "des-cbc")):
            return 0
        if "3des" in low:
            return 112
        if "sha1" in low or "group1" in low or "dsa" in low:
            return 80

    if "mlkem" in low or "ml-kem" in low or "kyber" in low:
        return {"512": 128, "768": 192, "1024": 256}.get(param_set or "")
    if "sntrup761" in low:
        return 192
    if "ml-dsa" in low or "mldsa" in low:
        return {"44": 128, "65": 192, "87": 256}.get(param_set or "")
    if "slh-dsa" in low:
        if param_set and param_set.startswith("128"):
            return 128
        if param_set and param_set.startswith("192"):
            return 192
        if param_set and param_set.startswith("256"):
            return 256

    if primitive in ("ae", "block-cipher", "stream-cipher"):
        if param_set in ("128", "192", "256"):
            return int(param_set)
        if param_set == "168":
            return 112

    if curve:
        return {
            "curve25519": 128,
            "edwards25519": 128,
            "secp256r1": 128,
            "secp256k1": 128,
            "secp384r1": 192,
            "curve448": 224,
            "edwards448": 224,
            "secp521r1": 256,
        }.get(curve)

    if param_set and param_set.isdigit() and ("rsa" in low or "dh" in low or "group" in low):
        bits = int(param_set)
        if bits >= 7680:
            return 192
        if bits >= 4096:
            return 152
        if bits >= 3072:
            return 128
        if bits >= 2048:
            return 112
        return 80

    return None


def _hash_ref(seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return f"crypto-{digest}"


def _valid_primitive(primitive: str) -> str:
    return primitive if primitive in _VALID_PRIMITIVES else "other"


def _protocol_type(family: str) -> str:
    low = family.strip().lower()
    return low if low in _VALID_PROTOCOL_TYPES else "other"


class _CBOMBuilder:
    """Assembles deduplicated CycloneDX 1.6 CBOM components, occurrences, and dependencies."""

    def __init__(self) -> None:
        self._components: dict[str, dict[str, Any]] = {}
        self._occurrences: dict[str, set[str]] = {}
        self._deps: dict[str, set[str]] = {}

    def _add_occurrence(self, ref: str, location: str) -> None:
        if location:
            self._occurrences.setdefault(ref, set()).add(location)

    def _add_dep(self, ref: str, target_ref: str) -> None:
        if ref and target_ref and ref != target_ref:
            self._deps.setdefault(ref, set()).add(target_ref)

    def _merge_properties(self, comp: dict[str, Any], new_props: list[dict[str, str]]) -> None:
        existing = {(p["name"], p["value"]) for p in comp.get("properties", [])}
        for prop in new_props:
            key = (prop["name"], prop["value"])
            if key not in existing:
                comp.setdefault("properties", []).append(prop)
                existing.add(key)

    def register_algorithm(
        self,
        *,
        name: str,
        primitive: str,
        status: QuantumStatus,
        family: str,
        location: str,
        key_bits: int | None = None,
        nist_level: int = 0,
        oid: str | None = None,
        standard: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        prim = _valid_primitive(primitive)
        curve = _infer_curve(name, details=details)
        param_set = _infer_parameter_set(name, key_bits=key_bits, curve=curve)
        mode = _infer_mode(name, prim)
        classical_level = _infer_classical_security_level(name, prim, status, param_set, curve)

        ref = _hash_ref(f"algorithm|{name.lower()}|{prim}|{param_set or ''}|{curve or ''}")
        self._add_occurrence(ref, location)

        props = [
            {"name": "pqprobe:quantum-status", "value": status.value},
            {"name": "pqprobe:family", "value": family},
        ]
        if standard:
            props.append({"name": "pqprobe:standard", "value": standard})

        if ref in self._components:
            comp = self._components[ref]
            if oid and "oid" not in comp["cryptoProperties"]:
                comp["cryptoProperties"]["oid"] = oid
            self._merge_properties(comp, props)
            return ref

        alg_props: dict[str, Any] = {
            "primitive": prim,
            "nistQuantumSecurityLevel": nist_level,
        }
        if param_set:
            alg_props["parameterSetIdentifier"] = param_set
        if curve:
            alg_props["curve"] = curve
        if mode:
            alg_props["mode"] = mode
        if classical_level is not None:
            alg_props["classicalSecurityLevel"] = classical_level
        if prim in _CRYPTO_FUNCTIONS:
            alg_props["cryptoFunctions"] = list(_CRYPTO_FUNCTIONS[prim])

        crypto_props: dict[str, Any] = {
            "assetType": "algorithm",
            "algorithmProperties": alg_props,
        }
        if oid:
            crypto_props["oid"] = oid

        self._components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto_props,
            "properties": props,
        }
        return ref

    def register_public_key(
        self,
        *,
        name: str,
        status: QuantumStatus,
        family: str,
        location: str,
        key_bits: int | None = None,
        nist_level: int = 0,
        oid: str | None = None,
        standard: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        alg_ref = self.register_algorithm(
            name=name,
            primitive="signature",
            status=status,
            family=family,
            location=location,
            key_bits=key_bits,
            nist_level=nist_level,
            oid=oid,
            standard=standard,
            details=details,
        )

        ref = _hash_ref(f"related-crypto-material|{name.lower()}|{location}|{key_bits}")
        self._add_occurrence(ref, location)
        self._add_dep(ref, alg_ref)

        if ref in self._components:
            return ref

        mat_props: dict[str, Any] = {
            "type": "public-key",
            "state": "active",
            "algorithmRef": alg_ref,
        }
        if key_bits:
            mat_props["size"] = key_bits

        crypto_props: dict[str, Any] = {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": mat_props,
        }
        if oid:
            crypto_props["oid"] = oid

        props = [
            {"name": "pqprobe:quantum-status", "value": status.value},
            {"name": "pqprobe:family", "value": family},
        ]
        if standard:
            props.append({"name": "pqprobe:standard", "value": standard})

        self._components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"{name} public key",
            "cryptoProperties": crypto_props,
            "properties": props,
        }
        return ref

    def register_certificate(self, asset: CryptoAsset) -> str:
        subject = str(asset.details.get("subject") or "")
        ref = _hash_ref(f"certificate|{asset.name.lower()}|{asset.location}|{subject}")
        self._add_occurrence(ref, asset.location)

        if ref in self._components:
            return ref

        cert_props: dict[str, Any] = {"certificateFormat": "X.509"}
        if subject:
            cert_props["subjectName"] = subject
        if asset.details.get("issuer"):
            cert_props["issuerName"] = asset.details["issuer"]
        if asset.details.get("not_before"):
            cert_props["notValidBefore"] = asset.details["not_before"]
        if asset.details.get("not_after"):
            cert_props["notValidAfter"] = asset.details["not_after"]

        sig_alg_name = asset.details.get("signature_algorithm")
        sig_oid = asset.details.get("signature_oid")
        if sig_alg_name or sig_oid:
            sig_meta = classify_signature_oid(str(sig_oid)) if sig_oid else None
            sig_ref = self.register_algorithm(
                name=str(sig_alg_name or (sig_meta.name if sig_meta else "unknown")),
                primitive="signature",
                status=sig_meta.status if sig_meta else asset.status,
                family=sig_meta.family if sig_meta else asset.family,
                location=asset.location,
                nist_level=sig_meta.nist_level if sig_meta else 0,
                oid=str(sig_oid) if sig_oid else None,
                standard=sig_meta.standard if sig_meta else None,
            )
            cert_props["signatureAlgorithmRef"] = sig_ref
            self._add_dep(ref, sig_ref)

        pubkey_ref = self.register_public_key(
            name=asset.name,
            status=asset.status,
            family=asset.family,
            location=asset.location,
            key_bits=asset.key_bits,
            nist_level=asset.nist_level,
            oid=asset.oid,
            standard=asset.standard,
            details=asset.details,
        )
        cert_props["subjectPublicKeyRef"] = pubkey_ref
        self._add_dep(ref, pubkey_ref)

        crypto_props: dict[str, Any] = {
            "assetType": "certificate",
            "certificateProperties": cert_props,
        }
        if asset.oid:
            crypto_props["oid"] = asset.oid

        props = [
            {"name": "pqprobe:quantum-status", "value": asset.status.value},
            {"name": "pqprobe:family", "value": asset.family},
        ]
        if asset.standard:
            props.append({"name": "pqprobe:standard", "value": asset.standard})

        cert_label = f"{subject} ({asset.name})" if subject else asset.name
        self._components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": cert_label,
            "cryptoProperties": crypto_props,
            "properties": props,
        }
        return ref

    def register_protocol(
        self,
        asset: CryptoAsset,
        crypto_refs: list[str],
        cipher_suites: list[tuple[str, str]],
    ) -> str:
        ref = _hash_ref(f"protocol|{asset.name.lower()}|{asset.location}")
        self._add_occurrence(ref, asset.location)

        proto_type = _protocol_type(asset.family)
        proto_props: dict[str, Any] = {"type": proto_type}
        parts = asset.name.split()
        if len(parts) >= 2 and parts[-1][0].isdigit():
            proto_props["version"] = parts[-1]

        unique_refs = sorted(set(crypto_refs))
        if unique_refs:
            proto_props["cryptoRefArray"] = unique_refs
            for cref in unique_refs:
                self._add_dep(ref, cref)

        if proto_type == "tls" and cipher_suites:
            seen_suites: set[str] = set()
            suite_entries: list[dict[str, Any]] = []
            for suite_name, suite_ref in cipher_suites:
                if suite_name in seen_suites:
                    continue
                seen_suites.add(suite_name)
                suite_entries.append({"name": suite_name, "algorithms": [suite_ref]})
            proto_props["cipherSuites"] = suite_entries

        crypto_props: dict[str, Any] = {
            "assetType": "protocol",
            "protocolProperties": proto_props,
        }
        if asset.oid:
            crypto_props["oid"] = asset.oid

        props = [
            {"name": "pqprobe:quantum-status", "value": asset.status.value},
            {"name": "pqprobe:family", "value": asset.family},
        ]
        if asset.standard:
            props.append({"name": "pqprobe:standard", "value": asset.standard})

        self._components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": asset.name,
            "cryptoProperties": crypto_props,
            "properties": props,
        }
        return ref

    def build(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        components: list[dict[str, Any]] = []
        for ref, comp in self._components.items():
            locs = sorted(self._occurrences.get(ref, ()))
            if locs:
                comp["evidence"] = {
                    "occurrences": [{"location": loc} for loc in locs],
                }
                for loc in locs:
                    comp["properties"].append({"name": "pqprobe:location", "value": loc})
            components.append(comp)

        dependencies: list[dict[str, Any]] = []
        for ref, targets in self._deps.items():
            if ref in self._components:
                valid_targets = sorted(t for t in targets if t in self._components)
                if valid_targets:
                    dependencies.append({"ref": ref, "dependsOn": valid_targets})

        return components, dependencies


def render_cbom(report: ScanReport) -> str:
    """Render a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document."""
    builder = _CBOMBuilder()

    for res in report.results:
        location_refs: dict[str, list[str]] = {}
        location_ciphers: dict[str, list[tuple[str, str]]] = {}
        protocols: list[CryptoAsset] = []

        for asset in res.assets:
            cdx_type = _ASSET_TYPE_MAP.get(asset.kind, "algorithm")
            if cdx_type == "protocol":
                protocols.append(asset)
                continue

            if cdx_type == "algorithm":
                ref = builder.register_algorithm(
                    name=asset.name,
                    primitive=asset.primitive,
                    status=asset.status,
                    family=asset.family,
                    location=asset.location,
                    key_bits=asset.key_bits,
                    nist_level=asset.nist_level,
                    oid=asset.oid,
                    standard=asset.standard,
                    details=asset.details,
                )
                if asset.kind == AssetKind.CIPHER:
                    location_ciphers.setdefault(asset.location, []).append((asset.name, ref))
            elif cdx_type == "related-crypto-material":
                ref = builder.register_public_key(
                    name=asset.name,
                    status=asset.status,
                    family=asset.family,
                    location=asset.location,
                    key_bits=asset.key_bits,
                    nist_level=asset.nist_level,
                    oid=asset.oid,
                    standard=asset.standard,
                    details=asset.details,
                )
            elif cdx_type == "certificate":
                ref = builder.register_certificate(asset)
            else:
                continue

            location_refs.setdefault(asset.location, []).append(ref)

        for proto in protocols:
            builder.register_protocol(
                proto,
                crypto_refs=location_refs.get(proto.location, []),
                cipher_suites=location_ciphers.get(proto.location, []),
            )

    components, dependencies = builder.build()

    cbom: dict[str, Any] = {
        "$schema": _CYCLONEDX_SCHEMA,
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
    if dependencies:
        cbom["dependencies"] = dependencies

    return json.dumps(cbom, indent=2)
