# Security Policy

## Supported Versions

Security fixes are maintained for the current minor release line:

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub or GitLab issues.

Instead, report vulnerabilities privately through GitHub Security Advisories:

- **GitHub Private Vulnerability Reporting:** <https://github.com/HybridMind1337/pqprobe/security/advisories/new>

When reporting an issue, please include:

- A clear description of the vulnerability and its potential security impact.
- Affected component(s) (for example, ASN.1 DER parser, TLS wire decoder, SSH KEXINIT parser, host filesystem scanner, CBOM merger, or hardening script generator).
- Minimal reproduction steps or a synthetic test fixture (without sensitive production keys or credentials).
- Your Python version and operating system.

The maintainer will acknowledge reports as promptly as practicable, assess severity and scope, and coordinate remediation and disclosure through the GitHub Security Advisory workflow.

## Security Design Assumptions

`pqprobe` is designed for defensive cryptographic auditing and research. Key safety invariants include:

- **No private key handling:** PEM inspection reads header lines to skip files labelled as `PRIVATE KEY`; WireGuard audits inspect only whether a non-empty `PresharedKey` entry is present.
- **Bounded network parsing:** Active TLS 1.3, STARTTLS, and SSH-2.0 probes enforce configurable socket timeouts and explicit packet size limits (`MAX_TLS_RECORD`, `MAX_SSH_PACKET`).
- **Symlink-safe filesystem traversal:** Host audits traverse directories without following symlinks (`followlinks=False`, `O_NOFOLLOW`) and enforce bounded file size and count limits.
- **Minimal subprocess surface:** Protocol probing and configuration parsing are implemented in pure Python. The only optional subprocess invocation is `openssl version` and `openssl list -kem-algorithms` during local `/` host audits, executed with `shell=False` and a 3-second timeout.
- **Review-before-apply hardening:** Generated bash hardening scripts (`--fix-script`) support `--dry-run`, back up modified files under `/var/backups/pqprobe-*`, and run `sshd -t` / `nginx -t` validation prior to reloading services. Operators should always review generated scripts before execution.

## Authorised Use

Only probe remote TLS, STARTTLS, and SSH endpoints or audit hosts that you own or have explicit authorisation to assess.
