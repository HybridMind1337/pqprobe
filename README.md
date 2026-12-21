# pqprobe

Post-quantum cryptographic readiness scanner, CycloneDX 1.6 CBOM generator, and PDF report tool for Linux hosts, TLS 1.3 endpoints, and SSH services.

Built on the Python 3.10+ standard library with zero third-party dependencies.

## Background

With NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) finalized, OpenSSH 9.9+/10.0, OpenSSL 3.5+, Cloudflare, and major browsers now negotiate hybrid post-quantum key exchange by default. The main near-term exposure is Harvest Now, Decrypt Later (HNDL), where encrypted traffic captured today over classical ECDH or DH can be decrypted later.

Auditing a Linux estate for PQC support normally means combining `openssl s_client`, `ssh -G`, grep scripts, and manual certificate inspection. `pqprobe` puts those checks into a single CLI that can run on any Linux server or CI runner without installing extra packages.

## Capabilities

### Live TLS 1.3 probing (`pqprobe tls`)

`pqprobe` builds and sends a raw TLS 1.3 `ClientHello` over TCP directly, so results do not depend on the host's local OpenSSL build. That lets an older Ubuntu 22.04 or Debian 12 box accurately test whether remote endpoints negotiate `X25519MLKEM768` (`0x11ec`), `SecP256r1MLKEM768` (`0x11eb`), `SecP384r1MLKEM1024` (`0x11ed`), pure ML-KEM groups, or legacy Kyber drafts (`0x6399`).

If a peer negotiates a classical group first, `pqprobe` sends a PQC-only `HelloRetryRequest` probe to detect non-default PQC groups. If a load balancer or middlebox drops multi-segment PQC `ClientHello` frames, it falls back to a compact classical `ClientHello` and marks the peer as PQC-intolerant in metadata. Pass `--all-groups` to probe every PQC group individually, or `--starttls smtp|imap|pop3|postgres` for mail and PostgreSQL endpoints.

Peer X.509 certificates are decoded with a pure-Python ASN.1 DER parser to inspect the public key algorithm, exact RSA modulus bit length, EC curve, signature hash OID, and expiration date.

### Live SSH probing (`pqprobe ssh`)

Connects over TCP, exchanges RFC 4253 identification banners, and parses the server's `SSH_MSG_KEXINIT` packet directly. Checks for `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com`, flags SHA-1 and Oakley group-1 KEX algorithms, legacy `ssh-rsa` / `ssh-dss` host keys, non-256-bit or broken ciphers, and weak MACs (`hmac-md5`, `hmac-sha1`, `umac-64`).

### Local Linux host audit (`pqprobe host`)

Audits on-disk configuration and service certificates under `/` (or an offline mounted filesystem via `--root /mnt/rootfs`):

- OpenSSH: `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf` (`KexAlgorithms`, `Ciphers`, `MACs`), `/etc/ssh/ssh_host_*.pub`, and host private key file permissions.
- Web and mail TLS: Nginx (`ssl_protocols`, `ssl_ecdh_curve`), Apache (`SSLProtocol`), HAProxy (`ssl-default-bind-curves`), Postfix (`smtpd_tls_protocols`, `tls_eecdh_auto_curves`), Dovecot (`ssl_min_protocol`, `ssl_curve_list`), local service certificates in `/etc/letsencrypt/live`, `/etc/nginx/ssl`, `/etc/ssl/localcerts`, `/etc/pki/tls/certs`.
- System defaults: `/etc/ssl/openssl.cnf`, `/etc/pki/tls/openssl.cnf` (`MinProtocol`, `Groups`), `/etc/crypto-policies/config` (RHEL/Fedora/Rocky), plus local `openssl list -kem-algorithms` when scanning `/`.
- VPN tunnels: WireGuard peers missing a 256-bit `PresharedKey` (Noise_IKpsk2), OpenVPN configurations missing `tls-crypt` / `tls-crypt-v2`, and IPsec (strongSwan/Libreswan) configs checked for RFC 8784 PPK / RFC 9370 ML-KEM and weak DH groups.

### Linux auto-discovery (`pqprobe discover`)

Reads `/proc/net/tcp`, `/proc/net/tcp6`, Nginx `server_name` blocks, and SSH configuration files to find listening TLS and SSH endpoints automatically. Pass `--scan` to audit the host and all discovered endpoints in one pass.

### Reporting, CBOM merging, compliance, and drift tracking

- Output formats: `terminal`, `json`, `cbom` (CycloneDX 1.6 with stable `bom-ref`s, `algorithmProperties` including `curve`/`parameterSetIdentifier`/`mode`, `evidence.occurrences`, and `dependencies`), `sarif` (SARIF 2.1.0 for GitHub Code Scanning), `markdown`, and `pdf` (pure-Python vector PDF 1.4).
- CBOM merging (`pqprobe merge host.cbom.json code.cbom.json -o merged.cbom.json`): combines CycloneDX 1.6 CBOMs across hosts or external code-level scanners, deduplicating algorithms, merging `evidence.occurrences`, and rewriting `bom-ref` links.
- Compliance mapping (`--compliance`, also included in JSON, Markdown, and PDF): maps findings to NIST IR 8547 (2030/2035 deadlines), NSA CNSA 2.0, and EU NIS2 / DORA.
- Safe hardening script (`--fix-script harden-pqc.sh`): writes an idempotent bash script with `--dry-run`, backups in `/var/backups/pqprobe-*`, and `sshd -t` / `nginx -t` validation before reloading services.
- Baseline comparison (`pqprobe diff base.json current.json`): tracks score changes, resolved findings, and regressions (`--fail-on-regression`).
- Pipe and subnet targets: read targets from `stdin` via `-i -` or pass IPv4/IPv6 CIDR subnets (up to 1024 hosts per CIDR, e.g. `10.0.0.0/24`).

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/HybridMind1337/pqprobe.git
cd pqprobe
pip install -e .
```

To run directly from source without installing:

```bash
PYTHONPATH=src python3 -m pqprobe --help
```

## Usage

Audit live TLS and SSH targets in one run with remediation snippets:

```bash
pqprobe audit --tls example.com cloudflare.com github.com --ssh github.com --remediate
```

Sample output:

```text
  pqprobe v0.2.0   Post-Quantum Readiness Report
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

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Scan or diff completed without breaching policy thresholds |
| `1` | Input, file, or argument error |
| `2` | Policy threshold triggered (`--fail-on` or `--fail-on-regression`) |

## Project layout

The package uses an MVC layout with shared protocol and parsing utilities:

```text
src/pqprobe/
├── cli.py                 # Argument parsing and command dispatch
├── models/                # Domain models (enums, crypto assets, findings, reports)
├── utils/                 # Shared helpers (binary framing, TLS wire codec, ASN.1 DER, SSH keys, network, fs, crypto catalog, PDF writer)
├── services/              # Probes (TLS, SSH), host auditors, compliance mapper, discovery, hardening script, scoring, diff
├── controllers/           # Concurrent scan orchestration and diff controller
└── views/                 # Renderers (terminal, ANSI/progress, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown, PDF)
```

## Security notes

- Private keys are never parsed, stored, or printed. PEM scanners check the first header line and skip any `PRIVATE KEY` file; WireGuard audits only check whether `PresharedKey` has a non-empty value.
- All network probes enforce strict socket timeouts and bounded packet reads (`MAX_TLS_RECORD`, `MAX_SSH_PACKET`).
- Directory walks do not follow symlinks (`followlinks=False`, `O_NOFOLLOW`) and enforce file size and file count limits.
- Parsing and protocol probing use pure Python without shell commands. The only optional subprocess call is `openssl version` and `openssl list -kem-algorithms` during a local `/` host audit, invoked with `shell=False` and a 3-second timeout.
- Only probe endpoints and systems you own or have explicit authorization to test.

## Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
