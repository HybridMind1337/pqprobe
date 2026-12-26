# Cross-Platform Synchronisation (GitHub → GitLab) and Academic Archival

This guide documents how **pqprobe** uses **GitHub** as its primary source of truth, **GitLab** as a one-way secondary mirror, and **Zenodo** (linked exclusively to GitHub) for persistent academic DOIs and ORCID attribution.

## Repository Topology

```text
GitHub: https://github.com/HybridMind1337/pqprobe  (Primary Repository — Source of Truth)
 ├──► Zenodo (GitHub Releases only → mints Concept DOI & Version DOIs → ORCID)
 └──► GitLab: https://gitlab.com/HybridMind/pqprobe (Secondary One-Way Mirror via GitHub Actions)
```

### Design Principles

1. **Single source of truth:** All development, pull requests, issues, and releases originate on GitHub (`https://github.com/HybridMind1337/pqprobe`).
2. **Exclusive Zenodo linkage:** Zenodo is connected **only** to the GitHub repository. Do **not** enable Zenodo or DataCite hooks on GitLab; doing so would risk minting duplicate academic records and split citation counts.
3. **Free, least-privilege one-way mirroring:** Native GitLab *Pull Mirroring* requires a paid GitLab Premium or Ultimate plan, and GitLab.com *Project Access Tokens* are likewise restricted to paid tiers. To remain free, maintainable, and strictly scoped to a single repository on GitLab.com Free, synchronisation is driven one-way from GitHub via `.github/workflows/gitlab-sync.yml` using a **repo-scoped SSH Deploy Key** with write permission (`can_push: true`).
4. **Pinned host key verification:** The workflow pins GitLab.com's official Ed25519 SSH host key (`StrictHostKeyChecking=yes`) and uses `IdentitiesOnly=yes` with a temporary key file cleaned up on exit.
5. **Loop prevention:** GitLab is never configured to push back to GitHub, and `.gitlab-ci.yml` performs only validation and testing—never Git pushes or deployments.
6. **Non-destructive sync:** The workflow never uses `--force`, `--mirror`, `--prune`, or `--delete`. Existing branches, tags, and history on GitLab are preserved, and any divergent history fails loudly instead of overwriting commits.

---

## Active Configuration (`HybridMind/pqprobe`)

| Setting | Platform | Value / Scope |
| :--- | :--- | :--- |
| Primary repository | GitHub | `https://github.com/HybridMind1337/pqprobe` |
| Secondary mirror | GitLab | `https://gitlab.com/HybridMind/pqprobe` (Public) |
| Repository variable `GITLAB_REPO_URL` | GitHub Actions | `git@gitlab.com:HybridMind/pqprobe.git` |
| Repository secret `GITLAB_SSH_KEY` | GitHub Actions | Private Ed25519 key paired with the GitLab Deploy Key (`can_push: true`, scoped strictly to `HybridMind/pqprobe`) |
| Optional variable `GITLAB_SYNC_RELEASES` | GitHub Actions | Unset by default; set to `true` together with `secrets.GITLAB_PUSH_TOKEN` (`api` scope) to also mirror GitHub Release descriptions via the GitLab Releases API |

### Protected Branch Note on GitLab

Once the `main` branch exists on GitLab, ensure the write-enabled Deploy Key (`GitHub Actions One-Way Sync`) is permitted under **Settings → Repository → Protected branches → `main` → Allowed to push and merge** so automated pushes from GitHub Actions succeed without relaxing branch protection.

---

## Rotating or Re-configuring Credentials

1. Generate a new Ed25519 keypair offline (`ssh-keygen -t ed25519 -N "" -C "github-actions-sync@pqprobe"`).
2. Add the public key under **GitLab → `HybridMind/pqprobe` → Settings → Repository → Deploy keys** with **Grant write permissions to this key** ticked, and allow the new key on the protected `main` branch.
3. Update the GitHub Actions secret `GITLAB_SSH_KEY` with the new private key, delete the local temporary key files, and remove the old Deploy Key from GitLab.
4. Trigger **GitHub → Actions → Sync to GitLab → Run workflow** (`workflow_dispatch`) to verify connectivity.

> **Safe default when unconfigured:** On forks or repositories where `GITLAB_REPO_URL` or the corresponding secret is unset, `.github/workflows/gitlab-sync.yml` exits cleanly with a notice rather than failing workflow runs.

---

## Zenodo Precedence and Release Archival Notes

When both `.zenodo.json` and `CITATION.cff` exist in the repository root:

- **Zenodo** gives **`.zenodo.json` strict precedence** over `CITATION.cff` (it reads only `.zenodo.json`).
- **GitHub** reads **`CITATION.cff`** to power its **"Cite this repository"** widget.

Because both files are maintained, `scripts/validate_metadata.py` runs in CI on both GitHub and GitLab to verify that version, licence, author, ORCID, title, and keywords remain consistent across `pyproject.toml`, `src/pqprobe/__init__.py`, `CITATION.cff`, and `.zenodo.json`.

### Concept DOI vs Version DOI

When Zenodo archives a GitHub release, it issues two DOIs:

- **Version DOI:** Permanently resolves to one exact, immutable release snapshot (e.g., `v0.3.0`). Always cite the **Version DOI** in research papers, benchmarks, and reproducibility packages.
- **Concept DOI:** Permanently represents the entire `pqprobe` software series and always resolves to the latest archived version. Use the **Concept DOI** in the `README.md` DOI badge, project webpages, and general citations referring to the software as a whole.
