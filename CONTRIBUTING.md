# Contributing

The project supports Python 3.10 or newer (`requires-python` in `pyproject.toml`).
CI runs the offline suites on the runner's default Python and again on 3.10.
All tests are offline and need no credentials.

## Local tests

Run from the repository root, ideally with Python 3.10:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The ApprovaBot and evaluation suites need the pinned engine extracted into
`engine/` (the same steps as `.github/workflows/policy-tests.yml`):

```bash
pin="$(sed -n 's/^ *ref: \([0-9a-f]\{40\}\)$/\1/p' .github/workflows/approvabot-pr.yml)"
mkdir -p engine
git archive "$pin" src/claude_review_gate | tar -x -C engine
python3 -m unittest discover -s .github/approvabot -v
python3 -m unittest discover -s evaluation -v
```

Do not use syntax or stdlib APIs newer than 3.10.
