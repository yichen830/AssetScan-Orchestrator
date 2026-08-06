# Contributing

## Development Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests
assetscan --help
```

## Local Smoke Test

Use dry-run for routine validation:

```bash
assetscan -t 192.168.1.10 --mode safe --dry-run -o /tmp/assetscan-smoke --reset-state
```

## Safety Rules

- Keep default behavior non-destructive.
- Do not add exploit execution, brute force, credential spraying, DoS, or destructive nuclei template execution.
- Preserve `--dry-run` and command audit behavior for new modules.
- Add tests for parser, command construction, risk logic, report output, and resume behavior changes.
- Do not commit `output/`, `logs/`, command output files, local virtual environments, or private scan targets.
