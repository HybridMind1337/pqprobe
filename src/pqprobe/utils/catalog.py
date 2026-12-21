from __future__ import annotations

from pqprobe.models.crypto import AlgorithmMeta
from pqprobe.models.enums import QuantumStatus

# IANA TLS Supported Groups + IETF Post-Quantum Hybrid Groups
TLS_GROUPS: dict[int, AlgorithmMeta] = {
    0x11EC: AlgorithmMeta(
        name="X25519MLKEM768",
        family="ML-KEM",
        primitive="kem",
        status=QuantumStatus.SAFE,
        nist_level=3,
        oid="2.16.840.1.101.3.4.4.2",
        standard="NIST FIPS 203 / draft-ietf-tls-ecdhe-mlkem",
    ),
    0x11EB: AlgorithmMeta(
        name="SecP256r1MLKEM768",
        family="ML-KEM",
        primitive="kem",
        status=QuantumStatus.SAFE,
        nist_level=3,
        oid="2.16.840.1.101.3.4.4.2",
        standard="NIST FIPS 203 / draft-ietf-tls-ecdhe-mlkem",
    ),
    0x11ED: AlgorithmMeta(
        name="SecP384r1MLKEM1024",
        family="ML-KEM",
        primitive="kem",
        status=QuantumStatus.SAFE,
        nist_level=5,
        oid="2.16.840.1.101.3.4.4.3",
        standard="NIST FIPS 203 / draft-ietf-tls-ecdhe-mlkem",
    ),
    0x0200: AlgorithmMeta(
        name="MLKEM512",
        family="ML-KEM",
        primitive="kem",
        status=QuantumStatus.SAFE,
        nist_level=1,
        oid="2.16.840.1.101.3.4.4.1",
        standard="NIST FIPS 203",
    ),
    0x0201: AlgorithmMeta(
        name="MLKEM768",
        family="ML-KEM",
        primitive="kem",
        status=QuantumStatus.SAFE,
        nist_level=3,
        oid="2.16.840.1.101.3.4.4.2",
        standard="NIST FIPS 203",
    ),
    0x0202: AlgorithmMeta(
        name="MLKEM1024",
        family="ML-KEM",
        primitive="kem",
        status=QuantumStatus.SAFE,
        nist_level=5,
        oid="2.16.840.1.101.3.4.4.3",
        standard="NIST FIPS 203",
    ),
    0x6399: AlgorithmMeta(
        name="X25519Kyber768Draft00",
        family="Kyber-Draft",
        primitive="kem",
        status=QuantumStatus.TRANSITIONAL,
        nist_level=3,
        standard="draft-tls-westerbaan-xyber768d00 (deprecated draft)",
        notes="Migrate to standardized X25519MLKEM768 (0x11ec).",
    ),
    0x639A: AlgorithmMeta(
        name="X25519Kyber512Draft00",
        family="Kyber-Draft",
        primitive="kem",
        status=QuantumStatus.TRANSITIONAL,
        nist_level=1,
        standard="Kyber draft (deprecated)",
    ),
    0xFE31: AlgorithmMeta(
        name="P256Kyber768Draft00",
        family="Kyber-Draft",
        primitive="kem",
        status=QuantumStatus.TRANSITIONAL,
        nist_level=3,
        standard="Kyber draft (deprecated)",
    ),
    0x001D: AlgorithmMeta("x25519", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030, standard="RFC 7748"),
    0x001E: AlgorithmMeta("x448", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030, standard="RFC 7748"),
    0x0017: AlgorithmMeta("secp256r1", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, oid="1.2.840.10045.3.1.7", sunset_year=2030, standard="FIPS 186-5"),
    0x0018: AlgorithmMeta("secp384r1", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, oid="1.3.132.0.34", sunset_year=2030, standard="FIPS 186-5"),
    0x0019: AlgorithmMeta("secp521r1", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, oid="1.3.132.0.35", sunset_year=2030, standard="FIPS 186-5"),
    0x0100: AlgorithmMeta("ffdhe2048", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030, standard="RFC 7919"),
    0x0101: AlgorithmMeta("ffdhe3072", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030, standard="RFC 7919"),
    0x0102: AlgorithmMeta("ffdhe4096", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030, standard="RFC 7919"),
}

PQC_TLS_GROUP_IDS: tuple[int, ...] = (
    0x11EC,  # X25519MLKEM768
    0x11EB,  # SecP256r1MLKEM768
    0x11ED,  # SecP384r1MLKEM1024
    0x0201,  # MLKEM768
    0x0202,  # MLKEM1024
    0x0200,  # MLKEM512
    0x6399,  # X25519Kyber768Draft00
)

TLS_CIPHER_SUITES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

SSH_KEX_CATALOG: dict[str, AlgorithmMeta] = {
    "mlkem768x25519-sha256": AlgorithmMeta("mlkem768x25519-sha256", "ML-KEM", "kem", QuantumStatus.SAFE, nist_level=3, oid="2.16.840.1.101.3.4.4.2", standard="NIST FIPS 203 / OpenSSH 9.9+"),
    "mlkem1024nistp384-sha384": AlgorithmMeta("mlkem1024nistp384-sha384", "ML-KEM", "kem", QuantumStatus.SAFE, nist_level=5, oid="2.16.840.1.101.3.4.4.3", standard="NIST FIPS 203"),
    "mlkem768nistp256-sha256": AlgorithmMeta("mlkem768nistp256-sha256", "ML-KEM", "kem", QuantumStatus.SAFE, nist_level=3, oid="2.16.840.1.101.3.4.4.2", standard="NIST FIPS 203"),
    "sntrup761x25519-sha512": AlgorithmMeta("sntrup761x25519-sha512", "NTRU-Prime", "kem", QuantumStatus.SAFE, nist_level=3, standard="OpenSSH Hybrid PQC"),
    "sntrup761x25519-sha512@openssh.com": AlgorithmMeta("sntrup761x25519-sha512@openssh.com", "NTRU-Prime", "kem", QuantumStatus.SAFE, nist_level=3, standard="OpenSSH 9.0+ Hybrid PQC"),
    "curve25519-sha256": AlgorithmMeta("curve25519-sha256", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "curve25519-sha256@libssh.org": AlgorithmMeta("curve25519-sha256@libssh.org", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "ecdh-sha2-nistp256": AlgorithmMeta("ecdh-sha2-nistp256", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "ecdh-sha2-nistp384": AlgorithmMeta("ecdh-sha2-nistp384", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "ecdh-sha2-nistp521": AlgorithmMeta("ecdh-sha2-nistp521", "ECDH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "diffie-hellman-group16-sha512": AlgorithmMeta("diffie-hellman-group16-sha512", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "diffie-hellman-group18-sha512": AlgorithmMeta("diffie-hellman-group18-sha512", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "diffie-hellman-group-exchange-sha256": AlgorithmMeta("diffie-hellman-group-exchange-sha256", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "diffie-hellman-group14-sha256": AlgorithmMeta("diffie-hellman-group14-sha256", "DH", "key-agree", QuantumStatus.VULNERABLE_HNDL, sunset_year=2030),
    "diffie-hellman-group14-sha1": AlgorithmMeta("diffie-hellman-group14-sha1", "DH", "key-agree", QuantumStatus.BROKEN, notes="Uses SHA-1."),
    "diffie-hellman-group1-sha1": AlgorithmMeta("diffie-hellman-group1-sha1", "DH", "key-agree", QuantumStatus.BROKEN, notes="1024-bit Oakley group with SHA-1."),
    "diffie-hellman-group-exchange-sha1": AlgorithmMeta("diffie-hellman-group-exchange-sha1", "DH", "key-agree", QuantumStatus.BROKEN, notes="Uses SHA-1."),
}

OID_NAMES: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.132.0.10": "secp256k1",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "2.5.4.3": "CN",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}

PQC_SIG_OIDS: dict[str, tuple[str, int, str]] = {
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", 2, "NIST FIPS 204"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", 3, "NIST FIPS 204"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", 5, "NIST FIPS 204"),
}
