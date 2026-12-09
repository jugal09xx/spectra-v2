# SPECTRA

SPECTRA (Security Pipeline for Enumeration, Classification, Triage, Reporting and Analysis) is a unified AppSec scanning CLI and web triage dashboard.

It wraps external tools that you install separately:

- Syft
- Grype
- Gitleaks
- Semgrep
- Snyk

## Quick Start

```powershell
pip install -e .[dev]
spectra doctor
spectra scan -b C:\path\to\projects
spectra serve --reports C:\path\to\projects\reports --dev
```

The dashboard is served by FastAPI. In development, `spectra serve --dev` also starts the Vite UI and proxies API calls to the backend.

## Choosing projects

Every sub-directory of `--base` is a project. To scan only some of them:

```bash
spectra scan -b ~/work --list-projects            # show what would be scanned
spectra scan -b ~/work -p api -p "web-*"          # only these (names or globs)
spectra scan -b ~/work -x legacy,sandbox          # everything except these
spectra scan -b ~/work -i                         # pick from a numbered list: 1,3,5-7
```

`projects` / `exclude_projects` in `spectra.yaml` set defaults; the flags replace them.

## Grype database

`spectra scan` runs `grype db update` once before scanning and then turns off Grype's own
per-call update check. Use `--skip-db-update` (or `grype.update_db: false`) when offline.
Output goes to `reports/grype-db.log`.

## Semgrep resource limits

Semgrep's job count and per-job memory default to `auto`: they are sized from the CPU count and
available RAM. Each Semgrep run gets a time limit, after which its whole process tree is killed.
Vendored, built and minified code is skipped. Tune these under `semgrep:` in `spectra.yaml`, or
with `--semgrep-jobs` / `--semgrep-max-memory`.

## Open findings in VS Code

Each finding has a **VS Code** button. It opens the file at the finding's line, with the
project's folder as the workspace. For dependency findings it opens the manifest or lockfile
at the package's entry. The server runs the `code` CLI, so:

- run `spectra serve` on the same machine as VS Code, as a normal (non-root) user;
- `code` must be on `PATH` (VS Code: *Shell Command: Install 'code' command in PATH*), or pass
  `--editor codium` / set `SPECTRA_EDITOR`;
- the project's location is recorded in `reports/<project>/meta.json` at scan time. For older
  reports, SPECTRA assumes `reports/` sits next to the project folders.

The endpoint only accepts requests from localhost, and only opens files inside the project folder.

