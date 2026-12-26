# Contributing to pqprobe

Thank you for your interest in contributing to **pqprobe**. Contributions from security engineers, system administrators, cryptographers, and researchers are welcome.

All development, issue tracking, and pull requests are managed on the primary GitHub repository: <https://github.com/HybridMind1337/pqprobe>. If you are viewing a mirror on GitLab, please submit issues and pull requests on GitHub so that discussions and reviews remain centralised.

## Code of Conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md). By contributing, you agree to uphold its standards.

## Core Design Principles

Before submitting changes, please note the architectural principles that keep `pqprobe` portable and auditable:

1. **Zero third-party runtime dependencies:** Runtime functionality must rely exclusively on the Python 3.10+ standard library (`dependencies = []` in [pyproject.toml](pyproject.toml)).
2. **Protocol independence:** Live TLS 1.3 and SSH-2.0 probing uses pure-Python wire parsers so remote measurements do not depend on the local host's OpenSSL build.
3. **Safety by default:** Never parse, store, or display private key material. Enforce bounded network reads, strict socket timeouts, symlink-safe filesystem traversal (`followlinks=False`, `O_NOFOLLOW`), and bounded file reads.
4. **MVC separation:** Keep domain models in `src/pqprobe/models/`, protocol and audit logic in `src/pqprobe/services/`, shared parsing/wire utilities in `src/pqprobe/utils/`, orchestration in `src/pqprobe/controllers/`, and output renderers in `src/pqprobe/views/`.
5. **Reproducible, offline-verifiable tests:** Unit tests must pass without live Internet access by using mock servers, synthetic wire fixtures, or temporary filesystem roots.

## Development Setup

Clone the repository and install it in editable mode using Python 3.10 or newer:

```bash
git clone https://github.com/HybridMind1337/pqprobe.git
cd pqprobe
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

You can also run directly from source without installing:

```bash
PYTHONPATH=src python3 -m pqprobe --help
```

## Running Tests and Validation

Run the full unit test suite before opening a pull request:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Validate citation, Zenodo, package, and documentation metadata:

```bash
python3 scripts/validate_metadata.py
```

Verify bytecode compilation across all modules:

```bash
python3 -m compileall -q src tests
```

## Making Changes

1. Fork the repository on GitHub and create a feature or bug-fix branch from `main`.
2. Keep commits focused, well-scoped, and descriptive.
3. Add or update unit tests in `tests/` covering new behaviour or bug fixes.
4. Update relevant documentation (`README.md`, `CHANGELOG.md`, and metadata files when versions or capabilities change).
5. Ensure all metadata files (`pyproject.toml`, `src/pqprobe/__init__.py`, `CITATION.cff`, `.zenodo.json`, and `CHANGELOG.md`) remain consistent when preparing a release.
6. Open a pull request against `main` using the repository pull request template.

## Reporting Bugs and Requesting Features

- **Bugs:** Use the [Bug Report](https://github.com/HybridMind1337/pqprobe/issues/new?template=bug_report.yml) template and include your Python version, operating system, command invocation, and minimal reproduction steps.
- **Features or new protocol/audit checks:** Use the [Feature Request](https://github.com/HybridMind1337/pqprobe/issues/new?template=feature_request.yml) template and cite the relevant RFC, NIST FIPS, or CycloneDX specification where applicable.
- **Security vulnerabilities:** Do **not** open a public issue. Follow the responsible disclosure process in [SECURITY.md](SECURITY.md).

## Licensing

By contributing to `pqprobe`, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
