from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import QuantumStatus, Severity
from pqprobe.services.scoring import evaluate_certificate
from pqprobe.utils.asn1 import parse_certificates_pem
from pqprobe.utils.fs import display_path, iter_files_safe, read_head_text, read_text_bounded, resolve_under_root
from pqprobe.utils.ssh_keys import peek_pem_label

_SKIP_BUNDLE_NAMES = {
    "ca-certificates.crt",
    "ca-bundle.crt",
    "ca-bundle.trust.crt",
    "tls-ca-bundle.pem",
}

_DEFAULT_CERT_DIRS = (
    "/etc/letsencrypt/live",
    "/etc/nginx/ssl",
    "/etc/ssl/localcerts",
    "/etc/pki/tls/certs",
)


def audit_local_certs(root: Path, extra_cert_dirs: list[Path]) -> tuple[list[CryptoAsset], list[Finding], int]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    cert_count = 0

    search_dirs = [resolve_under_root(root, rel) for rel in _DEFAULT_CERT_DIRS] + list(extra_cert_dirs)
    seen_paths: set[Path] = set()

    for directory in search_dirs:
        for cert_file in iter_files_safe(directory, suffixes=(".pem", ".crt", ".cer"), max_files=200):
            if cert_file in seen_paths or cert_file.name in _SKIP_BUNDLE_NAMES:
                continue
            seen_paths.add(cert_file)

            # Peek header first so private key PEM files are never read in full.
            head = read_head_text(cert_file, max_bytes=256)
            if not head or peek_pem_label(head) != "CERTIFICATE":
                continue

            pem_text = read_text_bounded(cert_file, max_bytes=128 * 1024)
            if not pem_text:
                continue

            certs = parse_certificates_pem(pem_text)
            if not certs:
                continue

            loc = display_path(cert_file, root)
            asset, cert_findings = evaluate_certificate(certs[0], location=loc)
            assets.append(asset)
            findings.extend(cert_findings)
            cert_count += 1

    return assets, findings, cert_count


def probe_local_openssl(root: Path) -> tuple[dict[str, object], list[Finding]]:
    info: dict[str, object] = {}
    findings: list[Finding] = []
    if root.resolve() != Path("/").resolve():
        return info, findings

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return info, findings

    try:
        ver_proc = subprocess.run(
            [openssl_bin, "version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        ver_str = ver_proc.stdout.strip()
        info["openssl_version"] = ver_str

        kem_proc = subprocess.run(
            [openssl_bin, "list", "-kem-algorithms"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        has_mlkem = "ml-kem" in kem_proc.stdout.lower() or "mlkem" in kem_proc.stdout.lower()
        info["openssl_mlkem_supported"] = has_mlkem
        if not has_mlkem:
            findings.append(
                Finding(
                    rule_id="HOST-OPENSSL-NO-MLKEM",
                    title="System OpenSSL lacks native ML-KEM support",
                    severity=Severity.MEDIUM,
                    status=QuantumStatus.VULNERABLE_HNDL,
                    location=openssl_bin,
                    algorithm=ver_str or "openssl",
                    hndl_risk=True,
                    description=(
                        f"Installed {ver_str or 'OpenSSL'} does not advertise ML-KEM in 'openssl list -kem-algorithms'."
                    ),
                    remediation=Remediation(
                        summary="Upgrade to OpenSSL 3.5+ (native FIPS 203/204/205) or install oqsprovider.",
                        reference="OpenSSL 3.5 / NIST FIPS 203",
                    ),
                )
            )
    except (OSError, subprocess.SubprocessError):
        pass

    return info, findings
