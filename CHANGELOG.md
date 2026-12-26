# Changelog

All notable changes to **pqprobe** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Recorded verified Zenodo DOIs (`10.5281/zenodo.25666737` Concept DOI and `10.5281/zenodo.25666738` `v0.3.0` Version DOI) and added Zenodo DOI and Latest Release badges to `README.md` and `CITATION.cff`.

## [0.3.0] — 2026-12-26

### Added

- **CycloneDX 1.6 CBOM enhancements:** Expanded `src/pqprobe/views/cbom.py` with stable `bom-ref` identifiers, `algorithmProperties` (normalised `curve`, `parameterSetIdentifier`, `mode`, `cryptoFunctions`), deduplicated `evidence.occurrences`, and component `dependencies` cross-references.
- **CBOM merging (`pqprobe merge`):** Added `src/pqprobe/services/cbom_merge.py` to combine multiple CycloneDX 1.6 CBOM files across hosts or external code scanners, deduplicating cryptographic assets, merging occurrences, and rewriting `bom-ref` references.
- **Explicit STARTTLS probing (`--starttls`):** Added `src/pqprobe/utils/starttls.py` supporting explicit STARTTLS negotiation for SMTP, IMAP, POP3, and PostgreSQL prior to raw TLS 1.3 PQC probing.
- **Expanded Linux host auditing (`src/pqprobe/services/host_system.py`):** Added auditing for system OpenSSL configurations (`/etc/ssl/openssl.cnf`, `/etc/pki/tls/openssl.cnf`), RHEL/Fedora/Rocky `/etc/crypto-policies/config`, local `openssl list -kem-algorithms`, Postfix, Dovecot, and IPsec (strongSwan/Libreswan RFC 8784 PPK / RFC 9370 ML-KEM and DH groups).
- **SSH MAC auditing:** Added weak SSH MAC classification and findings (`hmac-md5`, `hmac-sha1`, `umac-64`) across both live SSH probes and `sshd_config` host audits.
- **CIDR subnet expansion and `stdin` targets:** Added IPv4/IPv6 CIDR expansion (capped at 1024 hosts per CIDR) in `src/pqprobe/utils/network.py` and `-i -` standard input target streaming in `src/pqprobe/cli.py`.
- **Unit tests:** Added `tests/test_cbom.py` and `tests/test_v03_features.py` (33 offline unit tests in total).
- **Academic citation and archival metadata:** Added `CITATION.cff` (CFF 1.2.0) and `.zenodo.json` aligned with Enriko Todorov's ORCID (`0009-0009-4404-501X`).
- **Open-source governance and templates:** Added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`, `CHANGELOG.md`, GitHub issue/PR templates (`.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`), and GitLab issue templates (`.gitlab/issue_templates/`).
- **Cross-platform CI/CD and GitLab synchronisation:** Added `.gitlab-ci.yml`, `.github/workflows/gitlab-sync.yml`, `docs/GITLAB_SYNC.md`, and `scripts/validate_metadata.py` for automated metadata, citation, Zenodo, version, licence, and link verification.

### Changed

- Updated `README.md` with British English academic and operational documentation covering research motivation, objectives, methodology, limitations, FAIR4RS-aligned reproducibility guidance, citation instructions, and references.
- Updated `pyproject.toml` with expanded descriptive metadata, research audience classifier, and documentation/changelog project URLs (zero third-party runtime dependencies preserved).
- Hardened `.github/workflows/ci.yml` with explicit least-privilege `permissions`, package build validation, and automated metadata/citation checks.

### Fixed

- Aligned `README.md` CLI sample output version string with package version `0.3.0`.

## [0.2.0] — 2026-12-21

### Added

- Initial public commit (`78f6f45`) implementing the MVC architecture in `src/pqprobe/`:
  - Raw TLS 1.3 `ClientHello` prober (`pqprobe tls`) with hybrid/pure ML-KEM detection, HelloRetryRequest fallback, PQC-intolerance detection, `--all-groups` enumeration, and pure-Python ASN.1 DER X.509 certificate parser.
  - Raw RFC 4253 SSH-2.0 `SSH_MSG_KEXINIT` prober (`pqprobe ssh`) detecting `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com`.
  - Linux host auditor (`pqprobe host`) for OpenSSH, Nginx, Apache, HAProxy, WireGuard, OpenVPN, and local X.509 certificates (supporting offline `--root`).
  - Linux auto-discovery (`pqprobe discover`) via `/proc/net/tcp`, `/proc/net/tcp6`, Nginx, and SSH configurations.
  - Combined audit runner (`pqprobe audit`), deterministic scoring/grading, compliance checks (NIST IR 8547, NSA CNSA 2.0, EU NIS2/DORA), `--fix-script` bash hardening script generator, and baseline drift comparison (`pqprobe diff`).
  - Output renderers for terminal, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown, and pure-Python vector PDF 1.4.
  - GitHub Actions CI matrix across Python 3.10–3.13 and initial unit test suite.
