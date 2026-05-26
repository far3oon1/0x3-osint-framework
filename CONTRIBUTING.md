# Contributing

## Setup

```bash
git clone https://github.com/0x3-Security/0x3-osint-framework
cd 0x3-osint-framework
make install            # pip install -e ".[dev]"
cp .env.example .env    # edit and add real values
make test               # confirm everything still passes
```

## Workflow

1. Branch from `main`: `git checkout -b feat/short-description`.
2. Write code and a test for it (`tests/`).
3. Run `make lint && make test` until green.
4. Open a PR. CI must pass before merge.

## Adding a new OSINT module

1. Drop a new file under `src/osint_framework/modules/<category>/<name>.py`
   defining a class that inherits from `BaseOSINTModule` and implements
   `async def run(self, target, **kwargs) -> dict`.
2. Register it in `src/osint_framework/modules_registry.py` (both the import
   and the `build_modules()` list, plus an entry in `MODULE_CATALOG`).
3. Describe it in `src/osint_framework/portal/modules_meta.py` so the portal
   knows how to render its scan form.
4. Add a corresponding REST route in `src/osint_framework/api/routes.py` if
   the module deserves a first-class endpoint.
5. Write at least a smoke test under `tests/`.

## Coding standards

- Python ≥ 3.11
- `from __future__ import annotations` at the top of every file
- Type hints everywhere
- One short comment for genuinely non-obvious WHY; no narration of WHAT

## Code of conduct

Be excellent. Be specific in bug reports — include reproduction steps.
