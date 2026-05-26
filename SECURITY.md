# Security policy

## Reporting a vulnerability

Please **do not** open public issues for security problems. Email
`security@0x3.dev` with:

- a description of the vulnerability,
- steps to reproduce,
- the impact you observed, and
- any suggested mitigation.

We will acknowledge receipt within 72 hours and aim to ship a fix or
mitigation within 14 days of confirmation.

## Scope

This framework is intended for **authorized** security testing,
investigations, and defensive research. Do not use it to attack systems
you don't have permission to test.

## Responsible defaults

- The portal ships with `admin` / `change-me` — these MUST be overridden
  before exposing the portal beyond `localhost`.
- API authentication is enabled by default (`api.auth_enabled: true`).
- Tor support is opt-in (`--tor` flag or `tor.enabled: true`).
- No telemetry, no remote logging, no calls home.

## What we cannot fix

- Third-party APIs you call (Shodan, VirusTotal, Hunter.io, etc.) have their
  own terms of service and rate limits — respect them.
- Local credential storage relies on your OS / shell. Keep your `.env` file
  out of git (it's in `.gitignore`).
