from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from pqprobe.models.crypto import CryptoAsset
from pqprobe.models.enums import AssetKind, QuantumStatus, TargetType
from pqprobe.models.report import ScanReport, TargetResult
from pqprobe.services.host_audit import audit_linux_host
from pqprobe.services.ssh_probe import SSHKexInit, evaluate_ssh_kexinit
from pqprobe.views.cbom import (
    _VALID_PRIMITIVES,
    _VALID_PROTOCOL_TYPES,
    render_cbom,
)
from test_asn1_and_ssh_keys import make_synthetic_ssh_rsa_pubkey, make_synthetic_x509_der


def _assert_cbom_integrity(test: unittest.TestCase, doc: dict) -> dict[str, dict]:
    test.assertEqual(doc["$schema"], "http://cyclonedx.org/schema/bom-1.6.schema.json")
    test.assertEqual(doc["bomFormat"], "CycloneDX")
    test.assertEqual(doc["specVersion"], "1.6")

    by_ref: dict[str, dict] = {}
    for comp in doc["components"]:
        ref = comp["bom-ref"]
        test.assertNotIn(ref, by_ref, f"duplicate bom-ref: {ref}")
        by_ref[ref] = comp
        test.assertEqual(comp["type"], "cryptographic-asset")

        occs = comp.get("evidence", {}).get("occurrences", [])
        test.assertTrue(len(occs) >= 1, f"missing evidence.occurrences for {comp['name']}")
        for occ in occs:
            test.assertTrue(bool(occ.get("location")))

        cp = comp["cryptoProperties"]
        atype = cp["assetType"]
        if atype == "algorithm":
            ap = cp["algorithmProperties"]
            test.assertIn(ap["primitive"], _VALID_PRIMITIVES)
            test.assertIn("nistQuantumSecurityLevel", ap)
        elif atype == "protocol":
            pp = cp["protocolProperties"]
            test.assertIn(pp["type"], _VALID_PROTOCOL_TYPES)
        elif atype == "certificate":
            certp = cp["certificateProperties"]
            test.assertEqual(certp.get("certificateFormat"), "X.509")
        elif atype == "related-crypto-material":
            mp = cp["relatedCryptoMaterialProperties"]
            test.assertEqual(mp.get("type"), "public-key")

    # Verify all cross-references resolve to existing components
    for comp in doc["components"]:
        cp = comp["cryptoProperties"]
        if "certificateProperties" in cp:
            certp = cp["certificateProperties"]
            if "signatureAlgorithmRef" in certp:
                test.assertIn(certp["signatureAlgorithmRef"], by_ref)
            if "subjectPublicKeyRef" in certp:
                test.assertIn(certp["subjectPublicKeyRef"], by_ref)
        if "relatedCryptoMaterialProperties" in cp:
            mp = cp["relatedCryptoMaterialProperties"]
            if "algorithmRef" in mp:
                test.assertIn(mp["algorithmRef"], by_ref)
        if "protocolProperties" in cp:
            pp = cp["protocolProperties"]
            for cref in pp.get("cryptoRefArray", []):
                test.assertIn(cref, by_ref)
            for suite in pp.get("cipherSuites", []):
                for aref in suite.get("algorithms", []):
                    test.assertIn(aref, by_ref)

    for dep in doc.get("dependencies", []):
        test.assertIn(dep["ref"], by_ref)
        for target_ref in dep.get("dependsOn", []):
            test.assertIn(target_ref, by_ref)

    return by_ref


class CBOMTests(unittest.TestCase):
    def test_algorithm_properties_curves_and_multi_location_dedup(self) -> None:
        tls_res = TargetResult(
            target="edge.example.com:443",
            target_type=TargetType.TLS,
            score=100,
            grade="A+",
            pqc_ready=True,
            assets=[
                CryptoAsset("TLS 1.3", AssetKind.PROTOCOL, "edge.example.com:443", QuantumStatus.SAFE, family="TLS", primitive="protocol"),
                CryptoAsset(
                    "X25519MLKEM768",
                    AssetKind.KEY_EXCHANGE,
                    "edge.example.com:443",
                    QuantumStatus.SAFE,
                    family="ML-KEM",
                    primitive="kem",
                    nist_level=3,
                    oid="2.16.840.1.101.3.4.4.2",
                    standard="NIST FIPS 203",
                ),
                CryptoAsset(
                    "TLS_AES_256_GCM_SHA384",
                    AssetKind.CIPHER,
                    "edge.example.com:443",
                    QuantumStatus.SAFE,
                    family="AES",
                    primitive="ae",
                    nist_level=5,
                ),
            ],
        )
        host_res = TargetResult(
            target="host:/",
            target_type=TargetType.HOST,
            score=100,
            grade="A+",
            pqc_ready=True,
            assets=[
                CryptoAsset(
                    "X25519MLKEM768",
                    AssetKind.KEY_EXCHANGE,
                    "/etc/nginx/conf.d/tls.conf",
                    QuantumStatus.SAFE,
                    family="ML-KEM",
                    primitive="kem",
                    nist_level=3,
                ),
                CryptoAsset(
                    "x25519",
                    AssetKind.KEY_EXCHANGE,
                    "/etc/nginx/conf.d/tls.conf",
                    QuantumStatus.VULNERABLE_HNDL,
                    family="ECDH",
                    primitive="key-agree",
                    nist_level=0,
                ),
            ],
        )

        report = ScanReport(tool_version="0.2.0", results=[tls_res, host_res])
        doc1 = json.loads(render_cbom(report))
        doc2 = json.loads(render_cbom(report))
        by_ref = _assert_cbom_integrity(self, doc1)

        # Deterministic bom-refs across runs
        refs1 = [c["bom-ref"] for c in doc1["components"]]
        refs2 = [c["bom-ref"] for c in doc2["components"]]
        self.assertEqual(refs1, refs2)

        # X25519MLKEM768 deduplicated across live TLS + Nginx config with both locations
        mlkem_comps = [c for c in doc1["components"] if c["name"] == "X25519MLKEM768"]
        self.assertEqual(len(mlkem_comps), 1)
        mlkem = mlkem_comps[0]
        locs = [o["location"] for o in mlkem["evidence"]["occurrences"]]
        self.assertEqual(locs, ["/etc/nginx/conf.d/tls.conf", "edge.example.com:443"])
        ap = mlkem["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(ap["primitive"], "kem")
        self.assertEqual(ap["parameterSetIdentifier"], "768")
        self.assertEqual(ap["curve"], "curve25519")
        self.assertEqual(ap["nistQuantumSecurityLevel"], 3)
        self.assertEqual(ap["classicalSecurityLevel"], 192)
        self.assertEqual(ap["cryptoFunctions"], ["encapsulate", "decapsulate"])
        self.assertEqual(mlkem["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.4.2")

        # Pure EC group sets curve without redundant parameterSetIdentifier
        x25519 = next(c for c in doc1["components"] if c["name"] == "x25519")
        x25519_ap = x25519["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(x25519_ap["curve"], "curve25519")
        self.assertNotIn("parameterSetIdentifier", x25519_ap)
        self.assertEqual(x25519_ap["classicalSecurityLevel"], 128)

        # Cipher sets mode + parameterSetIdentifier + classicalSecurityLevel
        aes = next(c for c in doc1["components"] if c["name"] == "TLS_AES_256_GCM_SHA384")
        aes_ap = aes["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(aes_ap["primitive"], "ae")
        self.assertEqual(aes_ap["parameterSetIdentifier"], "256")
        self.assertEqual(aes_ap["mode"], "gcm")
        self.assertEqual(aes_ap["classicalSecurityLevel"], 256)

        # TLS protocol references negotiated algorithms & cipherSuites
        tls_proto = next(c for c in doc1["components"] if c["name"] == "TLS 1.3")
        pp = tls_proto["cryptoProperties"]["protocolProperties"]
        self.assertEqual(pp["type"], "tls")
        self.assertEqual(pp["version"], "1.3")
        self.assertIn(mlkem["bom-ref"], pp["cryptoRefArray"])
        self.assertIn(aes["bom-ref"], pp["cryptoRefArray"])
        self.assertEqual(pp["cipherSuites"][0]["name"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(pp["cipherSuites"][0]["algorithms"], [aes["bom-ref"]])
        self.assertIn(tls_proto["bom-ref"], by_ref)

    def test_host_and_ssh_cbom_schema_and_cross_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ssh_dir = root / "etc" / "ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "sshd_config").write_text(
                "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
                encoding="utf-8",
            )
            (ssh_dir / "ssh_host_rsa_key.pub").write_text(
                make_synthetic_ssh_rsa_pubkey(bits=2048) + "\n",
                encoding="utf-8",
            )

            wg_dir = root / "etc" / "wireguard"
            wg_dir.mkdir(parents=True)
            (wg_dir / "wg0.conf").write_text(
                "[Peer]\nPublicKey = ABC\nPresharedKey = SOME_PSK\n",
                encoding="utf-8",
            )

            ovpn_dir = root / "etc" / "openvpn"
            ovpn_dir.mkdir(parents=True)
            (ovpn_dir / "server.conf").write_text("tls-crypt ta.key\n", encoding="utf-8")

            cert_dir = root / "etc" / "ssl" / "localcerts"
            cert_dir.mkdir(parents=True)
            der = make_synthetic_x509_der(cn="api.internal", rsa_bits=2048)
            pem = (
                "-----BEGIN CERTIFICATE-----\n"
                + base64.encodebytes(der).decode("ascii")
                + "-----END CERTIFICATE-----\n"
            )
            (cert_dir / "api.pem").write_text(pem, encoding="utf-8")

            host_res = audit_linux_host(root=root)

        ssh_res = evaluate_ssh_kexinit(
            TargetResult(target="bastion.internal:22", target_type=TargetType.SSH),
            SSHKexInit(
                banner="SSH-2.0-OpenSSH_10.0p1",
                kex_algorithms=["mlkem768x25519-sha256", "curve25519-sha256"],
                host_key_algorithms=["ssh-ed25519", "rsa-sha2-512"],
                ciphers_c2s=["chacha20-poly1305@openssh.com", "aes128-ctr"],
                ciphers_s2c=["chacha20-poly1305@openssh.com", "aes128-ctr"],
                macs_c2s=["hmac-sha2-512-etm@openssh.com"],
            ),
        )

        report = ScanReport(tool_version="0.2.0", results=[host_res, ssh_res])
        doc = json.loads(render_cbom(report))
        by_ref = _assert_cbom_integrity(self, doc)

        # Certificate references resolve to real signature algorithm and public key material
        certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
        self.assertEqual(len(certs), 1)
        certp = certs[0]["cryptoProperties"]["certificateProperties"]
        sig_comp = by_ref[certp["signatureAlgorithmRef"]]
        self.assertEqual(sig_comp["cryptoProperties"]["assetType"], "algorithm")
        pk_comp = by_ref[certp["subjectPublicKeyRef"]]
        self.assertEqual(pk_comp["cryptoProperties"]["assetType"], "related-crypto-material")
        self.assertEqual(pk_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"], 2048)

        # VPN protocols map to valid CycloneDX 1.6 enum ("other")
        wg = next(c for c in doc["components"] if c["name"] == "WireGuard-Noise-IKpsk2")
        self.assertEqual(wg["cryptoProperties"]["protocolProperties"]["type"], "other")
        ovpn = next(c for c in doc["components"] if c["name"] == "OpenVPN-tls-crypt")
        self.assertEqual(ovpn["cryptoProperties"]["protocolProperties"]["type"], "other")

        # SSH protocol component links to KEX and cipher algorithms
        ssh_proto = next(c for c in doc["components"] if c["name"] == "SSH 2.0")
        self.assertEqual(ssh_proto["cryptoProperties"]["protocolProperties"]["type"], "ssh")
        self.assertEqual(ssh_proto["cryptoProperties"]["protocolProperties"]["version"], "2.0")
        self.assertTrue(len(ssh_proto["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]) >= 4)

        # mlkem768x25519-sha256 merges occurrences from both sshd_config and live bastion.internal:22
        ssh_kex = next(c for c in doc["components"] if c["name"] == "mlkem768x25519-sha256")
        kex_locs = [o["location"] for o in ssh_kex["evidence"]["occurrences"]]
        self.assertIn("/etc/ssh/sshd_config", kex_locs)
        self.assertIn("bastion.internal:22", kex_locs)
        self.assertEqual(ssh_kex["cryptoProperties"]["algorithmProperties"]["curve"], "curve25519")
        self.assertEqual(ssh_kex["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"], "768")

        # aes128-ctr classified as block-cipher with mode ctr
        ctr = next(c for c in doc["components"] if c["name"] == "aes128-ctr")
        self.assertEqual(ctr["cryptoProperties"]["algorithmProperties"]["primitive"], "block-cipher")
        self.assertEqual(ctr["cryptoProperties"]["algorithmProperties"]["mode"], "ctr")
        self.assertEqual(ctr["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"], "128")


if __name__ == "__main__":
    unittest.main()
