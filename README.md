# pqprobe

[![CI](https://github.com/HybridMind1337/pqprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/HybridMind1337/pqprobe/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/HybridMind1337/pqprobe)](https://github.com/HybridMind1337/pqprobe/releases)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25666737.svg)](https://doi.org/10.5281/zenodo.25666737)
[![GitHub Repository](https://img.shields.io/badge/GitHub-HybridMind1337%2Fpqprobe-181717?logo=github)](https://github.com/HybridMind1337/pqprobe)
[![GitLab Mirror](https://img.shields.io/badge/GitLab-HybridMind%2Fpqprobe-FC6D26?logo=gitlab&logoColor=white)](https://gitlab.com/HybridMind/pqprobe)
[![Python 3.10–3.13](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-green.svg)](LICENSE)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0009--4404--501X-A6CE39?logo=orcid&logoColor=white)](https://orcid.org/0009-0009-4404-501X)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Python%20stdlib%20only-blue.svg)](pyproject.toml)

Post-quantum cryptographic (PQC) readiness scanner, CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generator, and PDF report tool for Linux hosts, TLS 1.3 endpoints, and SSH services.

Built exclusively on the Python 3.10+ standard library with zero third-party runtime dependencies.

## Project Overview

`pqprobe` is a lightweight, self-contained research and operational auditing tool designed to measure post-quantum cryptographic adoption and produce machine-readable cryptographic inventories. It combines active wire-level protocol probing (TLS 1.3, STARTTLS, and SSH-2.0) with passive local or offline Linux host inspection, deterministic risk scoring, CycloneDX 1.6 CBOM generation and merging, regulatory alignment checks, baseline drift tracking, and safe remediation script generation.

- **Primary repository (source of truth):** <https://github.com/HybridMind1337/pqprobe>
- **Secondary repository (GitLab mirror):** <https://gitlab.com/HybridMind/pqprobe> (one-way automated mirror via GitHub Actions; see [docs/GITLAB_SYNC.md](docs/GITLAB_SYNC.md))
- **Academic archive (Zenodo):** Concept DOI [10.5281/zenodo.25666737](https://doi.org/10.5281/zenodo.25666737) (all versions); `v0.3.0` Version DOI [10.5281/zenodo.25666738](https://doi.org/10.5281/zenodo.25666738).

## Research Motivation

Following the finalisation of NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA), major cryptographic libraries and services—including OpenSSH 9.9+/10.0, OpenSSL 3.5+, Cloudflare, and modern web browsers—have begun negotiating hybrid post-quantum key exchange by default. The most immediate cryptographic risk facing operational infrastructure is **Harvest Now, Decrypt Later (HNDL)**, whereby encrypted network traffic recorded today over classical ECDH or finite-field DH handshakes could be retroactively decrypted once a cryptographically relevant quantum computer (CRQC) becomes feasible.

Empirical assessment and operational auditing of PQC readiness on Linux estates typically require stitching together `openssl s_client`, `ssh -G`, custom `grep` scripts, and manual X.509 certificate inspection. Worse, client-side tools bound to the host's system OpenSSL cannot accurately probe remote `X25519MLKEM768` or `SecP256r1MLKEM768` support from older distributions such as Ubuntu 22.04 or Debian 12. `pqprobe` addresses this measurement gap by implementing protocol handshakes and certificate parsing directly in pure Python.

## Research Objectives

1. **Decoupled protocol measurement:** Measure remote TLS 1.3 (including STARTTLS) and SSH-2.0 post-quantum key exchange negotiation independently of the scanner host's local cryptographic libraries.
2. **Standardised cryptographic inventory:** Emit and merge CycloneDX 1.6 CBOM artefacts with stable `bom-ref` identifiers, normalised algorithm parameters, evidence occurrences, and cross-referenced dependencies.
3. **End-to-end host visibility:** Consolidate configuration auditing across SSH, web/mail TLS terminators, system-wide OpenSSL/crypto-policies, VPN tunnels, and on-disk X.509 certificates—including offline mounted root filesystems.
4. **Reproducible longitudinal tracking:** Support deterministic JSON baselines, migration drift comparisons (`pqprobe diff`), and verifiable offline test fixtures suitable for longitudinal empirical studies and continuous integration pipelines.

## Academic and Practical Relevance

- **Applied cryptography and network measurement:** Enables repeatable measurement of hybrid ML-KEM deployment, HelloRetryRequest (HRR) fallback behaviour, and middlebox PQC intolerance across web, mail, database, and SSH infrastructure.
- **Cryptographic agility and CBOM engineering:** Bridges runtime/host cryptographic discovery with static code-level scanners via `pqprobe merge`, producing unified CycloneDX 1.6 inventories.
- **Governance and operational transition:** Maps technical cryptographic findings to NIST IR 8547 (2030 deprecation / 2035 disallowance), NSA CNSA 2.0, and EU NIS2 / DORA cryptographic hygiene criteria, while generating reviewable, `--dry-run`-capable Linux hardening scripts.

## Features and Capabilities

### Live TLS 1.3 probing (`pqprobe tls`)

`pqprobe` builds and sends a raw TLS 1.3 `ClientHello` over TCP directly, so results do not depend on the host's local OpenSSL build. That lets an older Ubuntu 22.04 or Debian 12 system accurately test whether remote endpoints negotiate `X25519MLKEM768` (`0x11ec`), `SecP256r1MLKEM768` (`0x11eb`), `SecP384r1MLKEM1024` (`0x11ed`), pure ML-KEM groups, or legacy Kyber drafts (`0x6399`).

If a peer negotiates a classical group first, `pqprobe` sends a PQC-only `HelloRetryRequest` probe to detect non-default PQC groups. If a load balancer or middlebox drops multi-segment PQC `ClientHello` frames, it falls back to a compact classical `ClientHello` and marks the peer as PQC-intolerant in metadata. Pass `--all-groups` to probe every PQC group individually, or `--starttls smtp|imap|pop3|postgres` for mail and PostgreSQL endpoints.

Peer X.509 certificates are decoded with a pure-Python ASN.1 DER parser to inspect the public key algorithm, exact RSA modulus bit length, elliptic curve, signature hash OID, and expiration date.

### Live SSH probing (`pqprobe ssh`)

Connects over TCP, exchanges RFC 4253 identification banners, and parses the server's `SSH_MSG_KEXINIT` packet directly. Checks for `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com`, flags SHA-1 and Oakley group-1 KEX algorithms, legacy `ssh-rsa` / `ssh-dss` host keys, non-256-bit or broken ciphers, and weak MACs (`hmac-md5`, `hmac-sha1`, `umac-64`).

### Local Linux host audit (`pqprobe host`)

Audits on-disk configuration and service certificates under `/` (or an offline mounted filesystem via `--root /mnt/rootfs`):

- **OpenSSH:** `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf` (`KexAlgorithms`, `Ciphers`, `MACs`), `/etc/ssh/ssh_host_*.pub`, and host private key file permissions.
- **Web and mail TLS:** Nginx (`ssl_protocols`, `ssl_ecdh_curve`), Apache (`SSLProtocol`), HAProxy (`ssl-default-bind-curves`), Postfix (`smtpd_tls_protocols`, `tls_eecdh_auto_curves`), Dovecot (`ssl_min_protocol`, `ssl_curve_list`), and local service certificates in `/etc/letsencrypt/live`, `/etc/nginx/ssl`, `/etc/ssl/localcerts`, and `/etc/pki/tls/certs`.
- **System defaults:** `/etc/ssl/openssl.cnf`, `/etc/pki/tls/openssl.cnf` (`MinProtocol`, `Groups`), `/etc/crypto-policies/config` (RHEL/Fedora/Rocky), plus local `openssl list -kem-algorithms` when scanning `/`.
- **VPN tunnels:** WireGuard peers missing a 256-bit `PresharedKey` (`Noise_IKpsk2`), OpenVPN configurations missing `tls-crypt` / `tls-crypt-v2`, and IPsec (strongSwan/Libreswan) configurations checked for RFC 8784 PPK / RFC 9370 ML-KEM and weak DH groups.

### Linux auto-discovery (`pqprobe discover`)

Reads `/proc/net/tcp`, `/proc/net/tcp6`, Nginx `server_name` blocks, and SSH configuration files to find listening TLS and SSH endpoints automatically. Pass `--scan` to audit the host and all discovered endpoints in one pass.

### Reporting, CBOM merging, compliance, and drift tracking

- **Output formats:** `terminal`, `json`, `cbom` (CycloneDX 1.6 with stable `bom-ref` identifiers, `algorithmProperties` including `curve`/`parameterSetIdentifier`/`mode`, `evidence.occurrences`, and `dependencies`), `sarif` (SARIF 2.1.0 for GitHub Code Scanning), `markdown`, and `pdf` (pure-Python vector PDF 1.4).
- **CBOM merging (`pqprobe merge host.cbom.json code.cbom.json -o merged.cbom.json`):** Combines CycloneDX 1.6 CBOMs across hosts or external code-level scanners, deduplicating algorithms, merging `evidence.occurrences`, and rewriting `bom-ref` links.
- **Compliance mapping (`--compliance`, also included in JSON, Markdown, and PDF):** Maps findings to NIST IR 8547 (2030/2035 deadlines), NSA CNSA 2.0, and EU NIS2 / DORA.
- **Safe hardening script (`--fix-script harden-pqc.sh`):** Writes an idempotent bash script with `--dry-run`, backups in `/var/backups/pqprobe-*`, and `sshd -t` / `nginx -t` validation before reloading services.
- **Baseline comparison (`pqprobe diff base.json current.json`):** Tracks score changes, resolved findings, and regressions (`--fail-on-regression`).
- **Pipe and subnet targets:** Read targets from `stdin` via `-i -` or pass IPv4/IPv6 CIDR subnets (up to 1024 hosts per CIDR, e.g. `10.0.0.0/24`).

## Architecture Overview

The package follows a Model–View–Controller (MVC) architecture with shared protocol and parsing utilities:

```text
src/pqprobe/
├── cli.py                 # Argument parsing and subcommand dispatch
├── models/                # Domain models (enums, crypto assets, findings, reports)
├── utils/                 # Shared helpers (binary framing, TLS wire codec, STARTTLS, ASN.1 DER, SSH keys, network, fs, crypto catalog, PDF writer)
├── services/              # Probes (TLS, SSH), host auditors, CBOM merger, compliance mapper, discovery, hardening script, scoring, diff
├── controllers/           # Concurrent scan orchestration (ThreadPoolExecutor) and diff controller
└── views/                 # Renderers (terminal, ANSI/progress, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown, PDF)
```

All parsing, wire framing, certificate decoding, CBOM serialisation, and vector PDF rendering are implemented using the Python standard library alone.

## Installation

Requires Python 3.10 or newer.

### Standard or editable installation from source

```bash
git clone https://github.com/HybridMind1337/pqprobe.git
cd pqprobe
pip install -e .
```

### Reproducible installation pinned to a specific commit or tag

For research studies or CI environments, pin an exact Git tag or commit SHA:

```bash
pip install "git+https://github.com/HybridMind1337/pqprobe.git@<commit-or-tag>"
```

### Running directly from source without installing

```bash
PYTHONPATH=src python3 -m pqprobe --help
```

## Usage Examples

Audit live TLS and SSH targets in one run with remediation snippets:

```bash
pqprobe audit --tls example.com cloudflare.com github.com --ssh github.com --remediate
```

Sample output:

```text
  pqprobe v0.3.0   Post-Quantum Readiness Report
  Overall  [███████████████░░░]  83/100   (2/4 PQC-ready)

  TARGET                TYPE   STATUS        SCORE     KEY EXCHANGE            DETAILS
  ────────────────────────────────────────────────────────────────────────────────────────────────────
  cloudflare.com:443    TLS    [PQC-READY]    92 (A)   X25519MLKEM768          AES-256-GCM · ECDSA P-256 · exp 2027-02-01
  github.com:443        TLS    [NOT-READY]    69 (C)   x25519                  AES-128-GCM · ECDSA P-256 · exp 2027-01-27
  github.com:22         SSH    [NOT-READY]    80 (B)   mlkem768x25519-sha256   3 PQC KEX · f2a366d0

  FINDINGS

  github.com:443
    [HIGH]  TLS-NO-PQC-KEX       Classical-only TLS key exchange (HNDL risk) (x25519)  [HNDL]
            Fix: Enable hybrid ML-KEM-768 + X25519 key exchange on the TLS terminator.
                 ssl_protocols TLSv1.3 TLSv1.2;
                 ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Enumerate all PQC TLS groups and export a PDF report plus a Linux hardening script:

```bash
pqprobe audit --tls example.com --ssh bastion.example.com --all-groups -f pdf -o pqc-report.pdf --fix-script harden-pqc.sh
```

Audit the local Linux host and export a CycloneDX 1.6 CBOM:

```bash
pqprobe host --format cbom --output host-cbom.json
```

Discover local services on a Linux server and audit them with compliance output:

```bash
pqprobe discover --scan --compliance --remediate
```

Scan a target list from `stdin`, probe STARTTLS mail servers, or merge CBOMs:

```bash
cat domains.txt | pqprobe tls -i - --workers 16 --format sarif --output results.sarif --fail-on high
pqprobe tls mail.example.com --starttls smtp
pqprobe ssh 10.0.0.0/24 --workers 16
pqprobe merge host-cbom.json code-cbom.json -o merged-cbom.json
```

Compare two JSON scans to verify migration progress:

```bash
pqprobe host -f json -o before.json
# apply sshd / nginx / wireguard changes
pqprobe host -f json -o after.json
pqprobe diff before.json after.json --fail-on-regression
```

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Scan or diff completed without breaching policy thresholds |
| `1` | Input, file, or argument error |
| `2` | Policy threshold triggered (`--fail-on` or `--fail-on-regression`) |

## Supported Environments

| Dimension | Support |
| :--- | :--- |
| **Python versions** | Python 3.10, 3.11, 3.12, 3.13 (tested in CI) |
| **Runtime dependencies** | None (Python standard library only) |
| **Network probing (`tls`, `ssh`)** | OS-independent (Linux, macOS, Windows) over TCP IPv4/IPv6 |
| **STARTTLS protocols** | SMTP (`25`/`587`), IMAP (`143`), POP3 (`110`), PostgreSQL (`5432`) |
| **Host audit (`host`)** | Linux filesystems (live `/` or offline mounted root via `--root`) |
| **Auto-discovery (`discover`)** | Linux (`/proc/net/tcp`, `/proc/net/tcp6`, Nginx and SSH configs) |
| **Audited host services** | OpenSSH, Nginx, Apache, HAProxy, Postfix, Dovecot, OpenSSL, RHEL/Fedora `crypto-policies`, WireGuard, OpenVPN, IPsec (strongSwan/Libreswan), X.509 PEM/DER stores |

## Methodology

1. **Active wire-level probing:**
   - *TLS 1.3:* Sends a primary `ClientHello` offering standardised and draft PQC groups alongside classical curves (`X25519`, `secp256r1`, `secp384r1`, `secp521r1`). When a server selects a classical group, a secondary PQC-only `HelloRetryRequest` probe determines whether non-default PQC groups are supported. If the large PQC `ClientHello` triggers a connection drop or alert, a compact classical fallback probe distinguishes PQC intolerance from unreachable endpoints.
   - *SSH-2.0:* Exchanges RFC 4253 version banners and decodes the server's `SSH_MSG_KEXINIT` name-lists for KEX, host keys, symmetric ciphers, and MAC algorithms without attempting authentication.
2. **Passive configuration and certificate analysis:**
   - Parses Linux daemon configuration files statically with bounded reads (`read_text_bounded`) and symlink-safe directory traversal (`followlinks=False`, `O_NOFOLLOW`), skipping any PEM file whose header identifies a `PRIVATE KEY`.
   - Parses X.509 certificates in pure Python (ASN.1 DER) to classify public key algorithms, RSA modulus lengths, EC curves, signature OIDs, and validity windows.
3. **Deterministic scoring and readiness classification:**
   - Each target starts at 100 points and incurs capped per-rule severity penalties (`CRITICAL`: 30, cap 45; `HIGH`: 20, cap 35; `MEDIUM`: 8, cap 20; `LOW`: 3, cap 10; `INFO`: 0).
   - Targets lacking verified PQC key exchange are capped at 75/100 and marked `NOT-READY`; `PQC-READY` requires verified PQC key exchange and zero `CRITICAL` or `HIGH` findings.
   - Grades map deterministically (`A+` ≥ 95, `A` ≥ 85, `B` ≥ 70, `C` ≥ 55, `D` ≥ 40, `F` < 40).
4. **CBOM and compliance projection:**
   - Discovered algorithms, protocols, certificates, and public keys are projected into CycloneDX 1.6 `cryptographic-asset` components with deterministic `bom-ref` identifiers and linked dependency graphs.
   - Compliance checks evaluate observed findings against technical criteria derived from NIST IR 8547, NSA CNSA 2.0, and EU NIS2 / DORA.

## Limitations

- **Authorised testing scope:** Active probing sends network handshakes to target ports and must only be executed against endpoints and systems that you own or have explicit authorisation to assess.
- **Certificate retrieval dependency on Python `ssl`:** While TLS 1.3 key-exchange probing uses raw TCP sockets independently of local OpenSSL, retrieving the peer X.509 certificate chain uses Python's `ssl` module without chain validation (`CERT_NONE`) to inspect leaf key parameters; endpoints requiring PQC-only handshakes unsupported by the local `ssl` module may not return a certificate during that secondary connection.
- **Static configuration parsing:** Local host audits parse common configuration files and directives statically rather than executing daemons (except optional `openssl version` and `openssl list -kem-algorithms` on `/`). Non-standard include paths, compiled-in distribution defaults not declared on disk, or dynamically reloaded runtime state may require complementing `pqprobe host` with live `pqprobe tls` / `pqprobe ssh` probes.
- **CIDR and concurrency bounds:** Subnet expansion is capped at 1024 host addresses per CIDR block and concurrency at 32 worker threads to prevent accidental network flooding.
- **Technical alignment versus formal compliance:** The `--compliance` checks evaluate technical cryptographic criteria mapped to NIST IR 8547, NSA CNSA 2.0, and EU NIS2 / DORA; they do not constitute formal legal or regulatory certification.
- **Platform specificity of discovery:** `pqprobe discover` relies on Linux `/proc/net/tcp` and `/proc/net/tcp6` files and is therefore Linux-specific (unless auditing an exported Linux rootfs via `--root`).

## Reproducibility

`pqprobe` is structured in alignment with the FAIR Principles for Research Software (FAIR4RS) to support reproducible measurement and verification workflows (without claiming formal third-party FAIR certification):

- **Zero external runtime dependencies:** Running `pqprobe` on any Python 3.10–3.13 interpreter avoids transitive dependency drift.
- **Offline verification suite:** All 33 unit tests run completely offline against mock TLS/SSH servers, synthetic ASN.1/X.509 certificates, and temporary Linux root filesystem fixtures:

  ```bash
  PYTHONPATH=src python3 -m unittest discover -s tests -v
  ```

- **Metadata verification:** Repository citation, Zenodo, version, licence, and documentation link consistency can be verified locally with:

  ```bash
  python3 scripts/validate_metadata.py
  ```

- **Deterministic audit snapshots:** Export JSON (`-f json`) and CycloneDX 1.6 CBOM (`-f cbom`) artefacts alongside your exact `pqprobe --version` and Git commit hash, and use `pqprobe diff` to verify changes across experimental runs or remediation phases.

## Security Notes

- Private keys are never parsed, stored, or printed. PEM scanners inspect header lines and skip any `PRIVATE KEY` file; WireGuard audits check only whether `PresharedKey` has a non-empty value.
- All network probes enforce strict socket timeouts and bounded packet reads (`MAX_TLS_RECORD`, `MAX_SSH_PACKET`).
- Directory walks do not follow symlinks (`followlinks=False`, `O_NOFOLLOW`) and enforce file size and file count limits.
- Parsing and protocol probing use pure Python without shell commands. The only optional subprocess call is `openssl version` and `openssl list -kem-algorithms` during a local `/` host audit, invoked with `shell=False` and a 3-second timeout.
- See [SECURITY.md](SECURITY.md) for the vulnerability disclosure process.

## Cross-Platform Repository Synchronisation

GitHub (`https://github.com/HybridMind1337/pqprobe`) is the primary repository and the exclusive integration point for Zenodo archival. One-way synchronisation to the secondary GitLab mirror (`https://gitlab.com/HybridMind/pqprobe`) is automated via GitHub Actions (`.github/workflows/gitlab-sync.yml`) using a repo-scoped SSH Deploy Key; full details and loop-prevention safeguards are documented in [docs/GITLAB_SYNC.md](docs/GITLAB_SYNC.md).

## Citation

Machine-readable citation metadata is provided in [CITATION.cff](CITATION.cff) (CFF 1.2.0) and [.zenodo.json](.zenodo.json). On GitHub, you can also use the **"Cite this repository"** button in the sidebar to copy APA or BibTeX citations.

### BibTeX (Software Citation)

```bibtex
@software{todorov_pqprobe_0_3_0,
  author       = {Todorov, Enriko},
  title        = {{pqprobe: Post-Quantum Cryptographic Readiness Scanner and CycloneDX 1.6 CBOM Generator}},
  version      = {0.3.0},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.25666738},
  url          = {https://github.com/HybridMind1337/pqprobe},
  license      = {MIT}
}
```

- **Version-specific DOI (`v0.3.0`):** `10.5281/zenodo.25666738` (<https://doi.org/10.5281/zenodo.25666738>) — recommended for academic papers, benchmarks, and reproducible experimental artefacts.
- **Concept DOI (all versions):** `10.5281/zenodo.25666737` (<https://doi.org/10.5281/zenodo.25666737>) — resolves permanently to the latest archived release; recommended for project webpages, CVs, and general references.

## Author and Contributors

- **Enriko Todorov** — Creator and Maintainer ([GitHub: @HybridMind1337](https://github.com/HybridMind1337), [ORCID: 0009-0009-4404-501X](https://orcid.org/0009-0009-4404-501X))

Contributions are welcome; please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## References

- **NIST FIPS 203:** *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, National Institute of Standards and Technology, 2024. <https://doi.org/10.6028/NIST.FIPS.203>
- **NIST FIPS 204:** *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, National Institute of Standards and Technology, 2024. <https://doi.org/10.6028/NIST.FIPS.204>
- **NIST FIPS 205:** *Stateless Hash-Based Digital Signature Standard (SLH-DSA)*, National Institute of Standards and Technology, 2024. <https://doi.org/10.6028/NIST.FIPS.205>
- **NIST IR 8547 (Initial Public Draft):** *Transition to Post-Quantum Cryptography Standards*, National Institute of Standards and Technology, 2024. <https://doi.org/10.6028/NIST.IR.8547.ipd>
- **NSA CNSA 2.0:** *Commercial National Security Algorithm Suite 2.0*, National Security Agency, 2022.
- **RFC 8446:** *The Transport Layer Security (TLS) Protocol Version 1.3*, IETF, 2018. <https://datatracker.ietf.org/doc/html/rfc8446>
- **RFC 4253:** *The Secure Shell (SSH) Transport Layer Protocol*, IETF, 2006. <https://datatracker.ietf.org/doc/html/rfc4253>
- **RFC 8784 / RFC 9370:** *Mixing Preshared Keys and Multiple Key Exchanges in IKEv2 for Post-Quantum Security*, IETF, 2020 / 2023.
- **OWASP CycloneDX 1.6:** *Cryptographic Bill of Materials (CBOM) Specification*, OWASP Foundation, 2024. <https://cyclonedx.org/specification/overview/>
- **OASIS SARIF 2.1.0:** *Static Analysis Results Interchange Format (SARIF) Version 2.1.0*, OASIS, 2020.
- **FAIR4RS Principles v1.0:** Chue Hong, N. P., Katz, D. S., Barker, M., et al. (2022). *FAIR Principles for Research Software (FAIR4RS Principles)*. Research Data Alliance. <https://doi.org/10.15497/RDA00068>

## Licence

`pqprobe` is distributed under the **MIT License**. See [LICENSE](LICENSE) for full terms.
