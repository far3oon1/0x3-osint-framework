# 0x3 OSINT Framework

Professional-grade open source intelligence framework with a browser **portal**,
REST API, and CLI — 24 modules covering domains, email, usernames, social
profiles, credential breaches, dark web, Telegram, and 6 third-party APIs.

## What you get

- **Portal** — browser dashboard with login, module grid, scan runner, history,
  settings. Single-page UX via HTMX, no build step.
- **REST API** — every module also exposed at `/api/v1/...` (FastAPI, OpenAPI
  docs, Prometheus metrics).
- **CLI** — rich terminal output via `0x3-osint domain whois example.com` etc.
- **Engine** — shared async core with cache, rate-limiting, optional Tor.

## Features

| Category       | Modules |
|----------------|---------|
| Domain         | WHOIS, DNS (A/AAAA/MX/NS/TXT/SOA/CNAME/SRV + AXFR + DNSSEC), subdomain discovery (brute + crt.sh + passive), SSL/TLS inspection, IP/domain geolocation |
| Email          | format / MX / SMTP / disposable validation, HIBP + XposedOrNot breach lookup, pattern + Hunter enumeration |
| Username       | 100+ platforms checked concurrently |
| Social         | GitHub, Reddit, HN, GitLab, Keybase, Medium profile extraction |
| Credentials    | HIBP + Dehashed breach search, paste-site monitoring |
| Dark web       | Ahmia.fi search, .onion crawler, Tor verifier |
| Telegram       | channel / user search, channel monitor (credentials / API keys / crypto), profile resolver |
| Integrations   | Shodan, VirusTotal, Dehashed, Hunter.io, Censys, GreyNoise |

## Quick start

```bash
git clone https://github.com/0x3-Security/0x3-osint-framework
cd 0x3-osint-framework

# 1. install
pip install -e ".[dev]"

# 2. set credentials (override the defaults!)
cp .env.example .env
# edit .env -> OSINT_PORTAL_USERNAME / OSINT_PORTAL_PASSWORD / *_API_KEY

# 3. launch
make run-portal     # http://localhost:8000  (browser portal)
make run-api        # http://localhost:8443  (REST + /docs)
0x3-osint --help    # CLI
```

## Portal

Visit `http://localhost:8000`, log in with the credentials from `.env`
(`admin` / `change-me` if you skip that step), and you'll see:

- **Dashboard** — all modules grouped by category, with live filter
- **Scan page** — pick a target + module-specific options, run, see JSON output
- **History** — every investigation is logged to `.cache/portal_history.db`
- **Settings** — read-only view of runtime config and which API integrations
  have credentials configured

## CLI

```bash
0x3-osint domain whois example.com
0x3-osint domain dns example.com
0x3-osint email validate user@example.com
0x3-osint username search johndoe
0x3-osint email breach user@example.com
0x3-osint integrations shodan 8.8.8.8
0x3-osint list-modules
```

Output formats: `--output json | table | tree | rich` (default).
Route everything through Tor: `--tor`.

## REST API

```bash
# Start the server
uvicorn osint_framework.api.server:app --host 0.0.0.0 --port 8443
# OpenAPI docs at http://localhost:8443/docs

curl -X POST http://localhost:8443/api/v1/domain/whois \
     -H "Content-Type: application/json" \
     -d '{"target": "example.com"}'
```

Key endpoints (all under `/api/v1`):

| Endpoint                       | Purpose |
|--------------------------------|---------|
| `POST /domain/{whois,dns,subdomains,ssl,geolocate}` | Domain modules |
| `POST /email/{validate,breach,enumerate}`           | Email modules |
| `POST /username/search`                             | Username sweep |
| `POST /social/profile`                              | Social profile |
| `POST /creds/{breach,pastes}`                       | Credentials |
| `POST /darkweb/{search,scan}` · `GET /darkweb/check-tor` | Dark web |
| `POST /telegram/{search,monitor,profile}`           | Telegram |
| `POST /integrations/{shodan,virustotal,dehashed,hunter,censys,greynoise}` | External APIs |
| `POST /batch`                                       | Run many modules at once |
| `GET  /modules`                                     | List registered modules |

## Configuration

Settings come from (in order of precedence) environment variables (prefix
`OSINT_`), `.env`, `~/.0x3/config.yaml`, or `config/default.yaml`.

```yaml
framework:
  max_workers: 10
  timeout: 30

tor:
  enabled: false
  proxy_host: 127.0.0.1
  proxy_port: 9050

api:
  port: 8443
  auth_enabled: true
  cors:
    enabled: true
    origins: ["*"]

rate_limiting:
  enabled: true
  default_rate: 1.0
  burst_size: 5
  per_domain:
    "api.shodan.io": 0.5
```

Environment variables for the portal and integrations:

```bash
export OSINT_PORTAL_USERNAME=admin
export OSINT_PORTAL_PASSWORD=$(openssl rand -hex 16)
export OSINT_PORTAL_SECRET_KEY=$(openssl rand -hex 32)
export OSINT_SHODAN_API_KEY=...
export OSINT_VIRUSTOTAL_API_KEY=...
export OSINT_HIBP_API_KEY=...
```

## Docker

```bash
docker compose up portal             # http://localhost:8000
docker compose --profile api up api  # http://localhost:8443
docker compose --profile cli run cli # interactive CLI
```

## Python API

```python
import asyncio
from osint_framework import Config, OSINTEngine
from osint_framework.modules_registry import register_all_modules

async def main():
    config = Config.from_yaml("config/default.yaml")
    engine = OSINTEngine(config)
    register_all_modules(engine, config)

    result = await engine.execute("domain_whois", "example.com")
    print(result.to_dict())

    await engine.close()

asyncio.run(main())
```

## Project layout

```
src/osint_framework/
  core/         engine, config, cache, rate limiter, output
  modules/      domain · email · username · social · credentials ·
                darkweb · telegram · integrations
  api/          FastAPI REST server (server, routes, models, auth)
  portal/       Web UI (FastAPI + Jinja2 + HTMX)
  cli.py        Typer CLI
  modules_registry.py   Single source of truth that wires every module
```

## Development

```bash
make install       # editable install + dev extras
make test          # pytest
make lint          # ruff + mypy + bandit
make format        # ruff format
```

CI runs on push / PR: lint, compile, tests on Python 3.11 + 3.12, Docker build,
and bandit security scan.

## License

MIT — see `LICENSE`.
