from __future__ import annotations

from pqprobe.models.crypto import AlgorithmMeta
from pqprobe.models.enums import QuantumStatus
from pqprobe.utils.catalog import (
    OID_NAMES,
    PQC_SIG_OIDS,
    PQC_TLS_GROUP_IDS,
    SSH_KEX_CATALOG,
    TLS_CIPHER_SUITES,
    TLS_GROUPS,
)

__all__ = [
    "OID_NAMES",
    "PQC_TLS_GROUP_IDS",
    "SSH_KEX_CATALOG",
    "TLS_CIPHER_SUITES",
    "TLS_GROUPS",
    "classify_cipher",
    "classify_public_key",
    "classify_signature_oid",
    "classify_ssh_kex",
    "classify_ssh_mac",
    "classify_tls_group",
    "classify_tls_group_name",
    "lookup_oid_name",
]


def lookup_oid_name(oid: str) -> str:
    return OID_NAMES.get(oid, oid)


def classify_tls_group(group_id: int) -> AlgorithmMeta:
    if group_id in TLS_GROUPS:
        return TLS_GROUPS[group_id]
    return AlgorithmMeta(
        name=f"unknown-group-0x{group_id:04x}",
        family="unknown",
        primitive="key-agree",
        status=QuantumStatus.UNKNOWN,
    )


def classify_tls_group_name(name: str) -> AlgorithmMeta:
    low = name.strip().lower()
    for meta in TLS_GROUPS.values():
        if meta.name.lower() == low:
            return meta
    if "mlkem" in low or "ml-kem" in low:
        level = 5 if "1024" in low else (1 if "512" in low else 3)
        return AlgorithmMeta(name.strip(), "ML-KEM", "kem", QuantumStatus.SAFE, nist_level=level, standard="NIST FIPS 203")
    if "kyber" in low:
        return AlgorithmMeta(name.strip(), "Kyber-Draft", "kem", QuantumStatus.TRANSITIONAL, nist_level=3)
    if any(tok in low for tok in ("x25519", "x448", "prime256", "secp", "p-256", "p-384", "p-521")):
        return AlgorithmMeta(name.strip(), "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030)
    return AlgorithmMeta(name.strip(), "unknown", "key-agree", QuantumStatus.UNKNOWN)


def classify_ssh_kex(name: str) -> AlgorithmMeta:
    key = name.strip().lower()
    if key in SSH_KEX_CATALOG:
        return SSH_KEX_CATALOG[key]
    if "mlkem" in key or "sntrup761" in key:
        fam = "ML-KEM" if "mlkem" in key else "NTRU-Prime"
        return AlgorithmMeta(name.strip(), fam, "kem", QuantumStatus.SAFE, nist_level=3)
    if "sha1" in key or "group1" in key:
        return AlgorithmMeta(name.strip(), "DH", "key-agree", QuantumStatus.BROKEN)
    if "ecdh" in key or "curve25519" in key or "diffie-hellman" in key:
        fam = "ECDH" if ("ecdh" in key or "curve" in key) else "DH"
        return AlgorithmMeta(name.strip(), fam, "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030)
    return AlgorithmMeta(name.strip(), "unknown", "key-agree", QuantumStatus.UNKNOWN)


def classify_ssh_mac(name: str) -> AlgorithmMeta:
    low = name.strip().lower()
    if low == "none" or any(bad in low for bad in ("md5", "sha1", "sha-1", "umac-64", "ripemd")):
        fam = "UMAC" if "umac" in low else "HMAC"
        return AlgorithmMeta(name.strip(), fam, "mac", QuantumStatus.BROKEN, notes="Weak or legacy SSH MAC.")
    if "sha2-512" in low or "sha512" in low:
        return AlgorithmMeta(name.strip(), "HMAC", "mac", QuantumStatus.SAFE, nist_level=5)
    if "sha2-256" in low or "sha256" in low:
        return AlgorithmMeta(name.strip(), "HMAC", "mac", QuantumStatus.SAFE, nist_level=3)
    if "umac-128" in low:
        return AlgorithmMeta(name.strip(), "UMAC", "mac", QuantumStatus.TRANSITIONAL, nist_level=1)
    return AlgorithmMeta(name.strip(), "HMAC", "mac", QuantumStatus.UNKNOWN)


def classify_cipher(name: str) -> AlgorithmMeta:
    low = name.strip().lower()
    if any(bad in low for bad in ("rc4", "arcfour")):
        return AlgorithmMeta(name.strip(), "Legacy-Symmetric", "stream-cipher", QuantumStatus.BROKEN, notes="Broken classical cipher.")
    if any(bad in low for bad in ("3des", "des-cbc", "null", "export", "blowfish")):
        return AlgorithmMeta(name.strip(), "Legacy-Symmetric", "block-cipher", QuantumStatus.BROKEN, notes="Broken classical cipher.")
    if "cbc" in low and ("sha" in low and "sha256" not in low and "sha384" not in low):
        return AlgorithmMeta(name.strip(), "AES-CBC", "block-cipher", QuantumStatus.BROKEN, notes="Legacy CBC + SHA-1 suite.")
    is_aead = any(tok in low for tok in ("gcm", "ccm", "poly1305"))
    if "aes_256" in low or "aes-256" in low or "aes256" in low or "chacha20" in low:
        fam = "ChaCha20" if "chacha20" in low else "AES"
        prim = "ae" if is_aead else "block-cipher"
        return AlgorithmMeta(name.strip(), fam, prim, QuantumStatus.SAFE, nist_level=5)
    if "aes_128" in low or "aes-128" in low or "aes128" in low or "camellia_128" in low:
        prim = "ae" if is_aead else "block-cipher"
        return AlgorithmMeta(name.strip(), "AES", prim, QuantumStatus.TRANSITIONAL, nist_level=1)
    return AlgorithmMeta(name.strip(), "Symmetric", "block-cipher", QuantumStatus.UNKNOWN)


def classify_public_key(algorithm: str, bits: int | None = None, oid: str | None = None) -> AlgorithmMeta:
    low = algorithm.strip().lower()
    if oid in PQC_SIG_OIDS:
        fam, lvl, std = PQC_SIG_OIDS[oid]
        return AlgorithmMeta(lookup_oid_name(oid), fam, "signature", QuantumStatus.SAFE, nist_level=lvl, oid=oid, standard=std)
    if oid and oid.startswith("2.16.840.1.101.3.4.3.") and lookup_oid_name(oid).startswith("SLH-DSA"):
        return AlgorithmMeta(lookup_oid_name(oid), "SLH-DSA", "signature", QuantumStatus.SAFE, nist_level=3, oid=oid, standard="NIST FIPS 205")
    if "ml-dsa" in low or "slh-dsa" in low or "dilithium" in low or "sphincs" in low:
        fam = "ML-DSA" if ("ml-dsa" in low or "dilithium" in low) else "SLH-DSA"
        return AlgorithmMeta(algorithm.strip(), fam, "signature", QuantumStatus.SAFE, nist_level=3, oid=oid, standard="NIST FIPS 204/205")
    if "dsa" in low and "ecdsa" not in low and "ed" not in low:
        return AlgorithmMeta(algorithm.strip(), "DSA", "signature", QuantumStatus.BROKEN, oid=oid)
    if "rsa" in low:
        if bits is not None and bits < 2048:
            return AlgorithmMeta(f"RSA-{bits}", "RSA", "signature", QuantumStatus.BROKEN, oid=oid or "1.2.840.113549.1.1.1")
        label = f"RSA-{bits}" if bits else "RSA"
        return AlgorithmMeta(
            label,
            "RSA",
            "signature",
            QuantumStatus.VULNERABLE_AUTH,
            oid=oid or "1.2.840.113549.1.1.1",
            sunset_year=2030 if (bits is not None and bits < 3072) else 2035,
            standard="NIST IR 8547",
        )
    if "ec" in low or "ed25519" in low or "ed448" in low:
        fam = "EdDSA" if "ed" in low else "ECDSA"
        return AlgorithmMeta(
            algorithm.strip(),
            fam,
            "signature",
            QuantumStatus.VULNERABLE_AUTH,
            oid=oid,
            sunset_year=2030 if (bits is not None and bits < 384) else 2035,
            standard="NIST IR 8547",
        )
    return AlgorithmMeta(algorithm.strip(), "unknown", "signature", QuantumStatus.UNKNOWN, oid=oid)


def classify_signature_oid(oid: str) -> AlgorithmMeta:
    name = lookup_oid_name(oid)
    low = name.lower()
    if "md5" in low or "sha1" in low:
        return AlgorithmMeta(name, "Weak-Hash", "signature", QuantumStatus.BROKEN, oid=oid)
    if oid in PQC_SIG_OIDS or name.startswith("SLH-DSA"):
        return classify_public_key(name, oid=oid)
    fam = "RSA" if "rsa" in low else ("ECDSA" if "ecdsa" in low else "EdDSA")
    return AlgorithmMeta(name, fam, "signature", QuantumStatus.VULNERABLE_AUTH, oid=oid, sunset_year=2030)
