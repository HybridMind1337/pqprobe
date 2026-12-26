#!/usr/bin/env python3
"""Validate citation, Zenodo, package, YAML, BibTeX, and Markdown metadata for pqprobe."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

EXPECTED_REPO_URL = "https://github.com/HybridMind1337/pqprobe"
EXPECTED_ORCID_ID = "0009-0009-4404-501X"
EXPECTED_ORCID_URL = f"https://orcid.org/{EXPECTED_ORCID_ID}"
ORCID_RE = re.compile(r"^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$")
PLACEHOLDER_DOI_RE = re.compile(
    r"(10\.5281/zenodo\.(?:X+|0+|123456\d*)|YOUR[_-]?DOI|PLACEHOLDER|TBD)",
    re.IGNORECASE,
)


def verify_orcid_checksum(orcid_id: str) -> bool:
    """Verify an ORCID iD against ISO 7064 Mod 11-2."""
    if not ORCID_RE.match(orcid_id):
        return False
    digits = orcid_id.replace("-", "")
    total = 0
    for ch in digits[:-1]:
        total = (total + int(ch)) * 2
    remainder = total % 11
    result = (12 - remainder) % 11
    expected = "X" if result == 10 else str(result)
    return digits[-1] == expected


def load_pyproject(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        import tomllib  # Python 3.11+

        return tomllib.loads(text)
    except ModuleNotFoundError:
        pass
    try:
        import tomli  # type: ignore[import-not-found]

        return tomli.loads(text)
    except ModuleNotFoundError:
        pass

    # Minimal fallback parser for Python 3.10 without tomli installed
    version_m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    deps_m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.MULTILINE | re.DOTALL)
    repo_m = re.search(r'^Repository\s*=\s*"([^"]+)"', text, re.MULTILINE)
    return {
        "project": {
            "version": version_m.group(1) if version_m else "",
            "dependencies": [x.strip() for x in deps_m.group(1).split(",") if x.strip()]
            if deps_m
            else ["<unparsed>"],
            "urls": {"Repository": repo_m.group(1) if repo_m else ""},
        }
    }


def load_yaml(path: Path) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "PyYAML is required to validate YAML files (install with: pip install pyyaml)"
        ) from exc
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def check_bibtex_in_readme(readme_text: str, expected_version: str, errors: list[str]) -> None:
    blocks = re.findall(r"```bibtex\s*(.*?)```", readme_text, re.DOTALL | re.IGNORECASE)
    if not blocks:
        errors.append("README.md: missing ```bibtex``` software citation block.")
        return
    bib = blocks[0]
    if not re.search(r"@software\s*\{", bib):
        errors.append("README.md BibTeX: expected @software entry type.")
    if bib.count("{") != bib.count("}"):
        errors.append("README.md BibTeX: unbalanced curly braces.")
    if f"{{{expected_version}}}" not in bib:
        errors.append(f"README.md BibTeX: version does not match {expected_version}.")
    if EXPECTED_REPO_URL not in bib:
        errors.append(f"README.md BibTeX: missing repository URL {EXPECTED_REPO_URL}.")
    if PLACEHOLDER_DOI_RE.search(bib):
        errors.append("README.md BibTeX: contains a placeholder DOI.")


def check_markdown_links(md_files: list[Path], errors: list[str]) -> None:
    link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    fence_re = re.compile(r"^```")
    for md_file in md_files:
        if not md_file.exists():
            continue
        in_fence = False
        for lineno, line in enumerate(md_file.read_text(encoding="utf-8").splitlines(), start=1):
            if fence_re.match(line.strip()):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in link_re.finditer(line):
                raw_target = match.group(1).strip().split()[0]
                if not raw_target or raw_target.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                rel_path = raw_target.split("#", 1)[0]
                if not rel_path:
                    continue
                target = (md_file.parent / rel_path).resolve()
                if not target.exists():
                    errors.append(
                        f"{md_file.relative_to(ROOT)}:{lineno}: broken local link '{raw_target}'"
                    )


def main() -> int:
    errors: list[str] = []

    # 1. Package metadata and __version__
    pyproject_path = ROOT / "pyproject.toml"
    init_path = ROOT / "src" / "pqprobe" / "__init__.py"
    license_path = ROOT / "LICENSE"
    cff_path = ROOT / "CITATION.cff"
    zenodo_path = ROOT / ".zenodo.json"
    changelog_path = ROOT / "CHANGELOG.md"
    readme_path = ROOT / "README.md"

    pyproject = load_pyproject(pyproject_path)
    project = pyproject.get("project", {})
    pkg_version = str(project.get("version", ""))
    deps = project.get("dependencies", [])
    if deps:
        errors.append(f"pyproject.toml: expected zero runtime dependencies, found {deps!r}")

    init_text = init_path.read_text(encoding="utf-8")
    init_ver_m = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    init_version = init_ver_m.group(1) if init_ver_m else ""
    if pkg_version != init_version:
        errors.append(
            f"Version mismatch: pyproject.toml has '{pkg_version}' vs __init__.py '{init_version}'"
        )

    if not license_path.is_file() or "MIT License" not in license_path.read_text(encoding="utf-8"):
        errors.append("LICENSE: missing or does not contain expected MIT License text.")

    # 2. CITATION.cff validation
    if not cff_path.is_file():
        errors.append("CITATION.cff: file not found.")
        cff: dict[str, Any] = {}
    else:
        cff = load_yaml(cff_path) or {}
        if str(cff.get("cff-version")) != "1.2.0":
            errors.append(f"CITATION.cff: cff-version must be '1.2.0', got {cff.get('cff-version')!r}")
        if cff.get("type") != "software":
            errors.append(f"CITATION.cff: type must be 'software', got {cff.get('type')!r}")
        for key in ("title", "message", "authors", "version", "repository-code", "license", "abstract", "keywords"):
            if not cff.get(key):
                errors.append(f"CITATION.cff: missing required/expected field '{key}'")
        if str(cff.get("version")) != pkg_version:
            errors.append(f"Version mismatch: CITATION.cff '{cff.get('version')}' != pyproject.toml '{pkg_version}'")
        if cff.get("license") != "MIT":
            errors.append(f"Licence mismatch: CITATION.cff has {cff.get('license')!r}, expected 'MIT'")
        if cff.get("repository-code") != EXPECTED_REPO_URL:
            errors.append(f"CITATION.cff: repository-code must be '{EXPECTED_REPO_URL}'")
        authors = cff.get("authors") or []
        if not authors or not isinstance(authors, list):
            errors.append("CITATION.cff: authors must be a non-empty list.")
        else:
            primary = authors[0]
            orcid_url = str(primary.get("orcid", ""))
            if orcid_url != EXPECTED_ORCID_URL:
                errors.append(f"CITATION.cff: primary author ORCID must be '{EXPECTED_ORCID_URL}', got '{orcid_url}'")
            elif not verify_orcid_checksum(orcid_url.removeprefix("https://orcid.org/")):
                errors.append(f"CITATION.cff: ORCID checksum failed for '{orcid_url}'")
        if PLACEHOLDER_DOI_RE.search(cff_path.read_text(encoding="utf-8")):
            errors.append("CITATION.cff: contains a placeholder DOI.")

    # 3. .zenodo.json validation
    if not zenodo_path.is_file():
        errors.append(".zenodo.json: file not found.")
        zenodo: dict[str, Any] = {}
    else:
        zenodo_raw = zenodo_path.read_text(encoding="utf-8")
        try:
            zenodo = json.loads(zenodo_raw)
        except json.JSONDecodeError as exc:
            errors.append(f".zenodo.json: invalid JSON ({exc})")
            zenodo = {}
        if zenodo:
            if zenodo.get("upload_type") != "software":
                errors.append(f".zenodo.json: upload_type must be 'software', got {zenodo.get('upload_type')!r}")
            if zenodo.get("access_right") != "open":
                errors.append(f".zenodo.json: access_right must be 'open', got {zenodo.get('access_right')!r}")
            if str(zenodo.get("license", "")).lower() != "mit":
                errors.append(f".zenodo.json: license must be 'mit', got {zenodo.get('license')!r}")
            if zenodo.get("language") != "eng":
                errors.append(f".zenodo.json: language must be 'eng', got {zenodo.get('language')!r}")
            if str(zenodo.get("version")) != pkg_version:
                errors.append(f"Version mismatch: .zenodo.json '{zenodo.get('version')}' != pyproject.toml '{pkg_version}'")
            creators = zenodo.get("creators") or []
            if not creators or not isinstance(creators, list):
                errors.append(".zenodo.json: creators must be a non-empty list.")
            else:
                primary_creator = creators[0]
                if primary_creator.get("name") != "Todorov, Enriko":
                    errors.append(f".zenodo.json: unexpected primary creator name {primary_creator.get('name')!r}")
                z_orcid = str(primary_creator.get("orcid", ""))
                if z_orcid != EXPECTED_ORCID_ID:
                    errors.append(f".zenodo.json: creator orcid must be bare '{EXPECTED_ORCID_ID}', got '{z_orcid}'")
                elif not verify_orcid_checksum(z_orcid):
                    errors.append(f".zenodo.json: ORCID checksum failed for '{z_orcid}'")
            if cff and zenodo.get("title") != cff.get("title"):
                errors.append("Title mismatch between .zenodo.json and CITATION.cff.")
            if cff and zenodo.get("keywords") != cff.get("keywords"):
                errors.append("Keywords mismatch between .zenodo.json and CITATION.cff.")
            if PLACEHOLDER_DOI_RE.search(zenodo_raw):
                errors.append(".zenodo.json: contains a placeholder DOI.")

    # 4. CHANGELOG.md and README.md checks
    if changelog_path.is_file():
        changelog_text = changelog_path.read_text(encoding="utf-8")
        if f"## [{pkg_version}]" not in changelog_text:
            errors.append(f"CHANGELOG.md: missing heading '## [{pkg_version}]'")
    else:
        errors.append("CHANGELOG.md: file not found.")

    if readme_path.is_file():
        readme_text = readme_path.read_text(encoding="utf-8")
        if PLACEHOLDER_DOI_RE.search(readme_text):
            errors.append("README.md: contains a placeholder DOI.")
        check_bibtex_in_readme(readme_text, pkg_version, errors)
    else:
        errors.append("README.md: file not found.")

    # 5. Validate all YAML configuration files
    yaml_files = [
        ROOT / ".gitlab-ci.yml",
        *sorted((ROOT / ".github" / "workflows").glob("*.yml")),
        *sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml")),
    ]
    for yf in yaml_files:
        if not yf.exists():
            continue
        try:
            parsed = load_yaml(yf)
            if parsed is None:
                errors.append(f"{yf.relative_to(ROOT)}: YAML file is empty.")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{yf.relative_to(ROOT)}: YAML parse error ({exc})")

    # 6. Validate local Markdown links
    md_files = [
        ROOT / "README.md",
        ROOT / "CONTRIBUTING.md",
        ROOT / "CODE_OF_CONDUCT.md",
        ROOT / "SECURITY.md",
        ROOT / "SUPPORT.md",
        ROOT / "CHANGELOG.md",
        ROOT / "docs" / "GITLAB_SYNC.md",
        ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md",
        *sorted((ROOT / ".gitlab" / "issue_templates").glob("*.md")),
    ]
    check_markdown_links(md_files, errors)

    if errors:
        print("Metadata validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Metadata validation OK (version={pkg_version}, ORCID={EXPECTED_ORCID_ID}, "
        f"{len(yaml_files)} YAML files and {len(md_files)} Markdown files checked)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
