# Contributing

Thank you for your interest in contributing to `sap-config-code-agent`!

## Branching Workflow

- `main` is production.
- `develop` is the integration branch. Open all pull requests against `develop`.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
pytest -v
bash scripts/demo_walkthrough.sh
```

## Contribution Guidelines

1. **Zero-SAP tests required**: Every new feature or bug fix must include deterministic unit/integration tests that run offline with no SAP system and no paid API keys.
2. **Preserve all safety invariants**: Never weaken sandbox-only enforcement, human hash approval, transport non-release, PII redaction, or code quality gates.
3. **Keep lint and CI green**: `ruff check src tests` and `pytest -v` must pass before requesting review.
4. **License**: All contributions are licensed under the MIT License (`LICENSE`).
