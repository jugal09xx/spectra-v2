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

