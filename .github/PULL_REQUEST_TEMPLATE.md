## Summary

Provide a concise summary of the changes and their motivation.

## Related Issue(s)

Closes #

## Type of Change

- [ ] Bug fix (non-breaking change addressing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Documentation or academic metadata update
- [ ] CI/CD or build configuration change
- [ ] Refactoring or test improvement (no functional change)

## Checklist

- [ ] Changes adhere to the zero third-party runtime dependency policy (`pyproject.toml`).
- [ ] Unit tests have been added or updated, and `PYTHONPATH=src python3 -m unittest discover -s tests -v` passes offline.
- [ ] Metadata validation (`python3 scripts/validate_metadata.py`) passes without errors.
- [ ] Documentation (`README.md`, `CHANGELOG.md`, `CITATION.cff`, `.zenodo.json`) is updated where applicable.
- [ ] No private keys, credentials, or secrets are included.
