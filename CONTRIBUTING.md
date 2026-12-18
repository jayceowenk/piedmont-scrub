# Contributing to Piedmont Scrub

A useful contribution starts with a concrete example. If a detector misses an identifier or flags ordinary code, show the smallest fictional input that reproduces it. Include a nearby case that should stay unchanged. Please follow the [security reporting guide](SECURITY.md) for vulnerabilities.

## Python checks

Use Python 3.11 or newer and an isolated virtual environment. The optional NLP test uses an in-memory English pipeline, so no trained model download is necessary.

```bash
python -m pip install -e '.[test,nlp]'
ruff check src tests tools
ruff format --check src tests tools
pytest -q
```

## Review console

Use a recent Node.js LTS release. From the project root, install the locked dependencies and rebuild the static application.

```bash
cd ui
npm ci
npm run build
npm run dev
```

For development, start the demo review server in another terminal on port 8741. Append the session fragment from its URL to the Vite loopback URL. Only use fictional inputs during development. Include the rebuilt files under `src/piedmont_scrub/static` with UI changes.

To exercise the packaged UI, stop the running review server and run `python tools/check_ui.py` from the repository root with Python Playwright and Chromium installed. The check uses a temporary demo, exercises keyboard review and column edits, checks mobile widths and verifies the resulting signed export.

## Before submitting

- Explain which review decision the change affects and how you tested it.
- Keep the default runtime offline. Use local, synthetic fixtures and avoid external fonts or analytics.
- Add a regression test for a new detector, policy, format or release rule. Check both the proposed edits and the serialized dossier.
- Keep generated ledgers, real keys, local URLs and production data out of commits. Use the demo when a screenshot helps.
