<p align="center"><img src="assets/banner.svg" alt="pe-import-lens banner" width="100%"/></p>

# PE Import Lens

[![CI](https://github.com/gravion-ux/pe-import-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/pe-import-lens/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Dependency-free triage of Windows PE import tables.**

Built as a companion to WinAPI Sentinel: source-level review on one side,
binary-level import triage on the other.

## Usage

```bash
pip install -e .
pe-import-lens scan suspicious.exe
pe-import-lens scan suspicious.exe --json
```

Exit code is non-zero when a high-severity import is flagged.

## License

MIT

## How it works

The parser reads the PE header and import directory directly (PE32 and
PE32+), resolves imported DLLs and functions, and scores each import
against a severity catalogue of APIs commonly abused for injection,
persistence, and credential access. Findings print as text or JSON, and
the exit code is non-zero when a high-severity import is flagged, so the
tool drops into CI or a triage pipeline.

## Scope and limitations

- Static import-table triage only: dynamically resolved imports
  (`GetProcAddress` chains) and packed binaries can hide behaviour.
- A flagged import is a triage signal, not a malware verdict; plenty of
  legitimate software imports the same APIs.
- Analyse binaries you own or are authorised to examine.

## Development

```bash
pip install -e .
pytest
```

CI and CodeQL run on every push and pull request. See
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[SECURITY.md](SECURITY.md) for the security policy.

## What it flags

Imports are scored against a severity catalogue grouped by abuse
pattern:

- **Injection:** cross-process memory allocation, writes, and remote
  thread creation imports.
- **Persistence:** registry writes, service creation, and scheduled-task
  related imports.
- **Credential access:** imports associated with reading credential
  stores or process memory of security tools.
- **Evasion:** dynamic resolution and anti-debug imports that suggest
  the static table understates real behaviour.

## Output

Text output lists each flagged import with its DLL, function, severity,
and the abuse pattern it matches. `--json` emits the same findings as
structured records for pipeline use. The process exit code is non-zero
when any high-severity import is present, zero otherwise, so a CI job
can gate on it directly.
