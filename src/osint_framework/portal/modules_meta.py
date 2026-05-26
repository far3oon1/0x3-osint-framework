"""UI metadata for every OSINT module exposed in the portal.

Defines, per-module:
  - the human-readable label and category
  - the target placeholder text shown in the scan form
  - any extra form fields (name, label, type, default, options) the module
    accepts as kwargs

This is the single source of truth the portal renders the scan form from.
"""

from __future__ import annotations

from typing import Any

# Extra kwargs forms. type ∈ {"text", "int", "bool", "select"}
ModuleField = dict[str, Any]


MODULES_META: dict[str, dict[str, Any]] = {
    # ---- Domain --------------------------------------------------------
    "domain_whois": {
        "label": "WHOIS Lookup",
        "category": "Domain",
        "icon": "globe",
        "description": "Registrar, dates, name servers, registrant info.",
        "target_placeholder": "example.com",
        "fields": [],
    },
    "domain_dns": {
        "label": "DNS Enumeration",
        "category": "Domain",
        "icon": "globe",
        "description": "A / AAAA / MX / NS / TXT / SOA / CNAME / SRV + AXFR + DNSSEC.",
        "target_placeholder": "example.com",
        "fields": [],
    },
    "domain_subdomains": {
        "label": "Subdomain Discovery",
        "category": "Domain",
        "icon": "globe",
        "description": "DNS brute-force + crt.sh certificate transparency + passive sources.",
        "target_placeholder": "example.com",
        "fields": [
            {"name": "max_concurrent", "label": "Max concurrent", "type": "int", "default": 50},
        ],
    },
    "domain_ssl": {
        "label": "SSL / TLS Inspection",
        "category": "Domain",
        "icon": "globe",
        "description": "Certificate issuer, SANs, validity, fingerprints, chain.",
        "target_placeholder": "example.com",
        "fields": [
            {"name": "port", "label": "Port", "type": "int", "default": 443},
        ],
    },
    "domain_geolocate": {
        "label": "IP / Domain Geolocation",
        "category": "Domain",
        "icon": "globe",
        "description": "Country, city, ISP, ASN, proxy / hosting detection.",
        "target_placeholder": "8.8.8.8 or example.com",
        "fields": [],
    },

    # ---- Email ---------------------------------------------------------
    "email_validate": {
        "label": "Email Validation",
        "category": "Email",
        "icon": "mail",
        "description": "Format, MX, optional SMTP probe, disposable provider check.",
        "target_placeholder": "user@example.com",
        "fields": [
            {"name": "verify_smtp", "label": "SMTP verify", "type": "bool", "default": True},
        ],
    },
    "email_breach": {
        "label": "Email Breach Check",
        "category": "Email",
        "icon": "mail",
        "description": "HIBP + XposedOrNot breach corpora.",
        "target_placeholder": "user@example.com",
        "fields": [],
    },
    "email_enumerate": {
        "label": "Email Enumeration",
        "category": "Email",
        "icon": "mail",
        "description": "Patterns, Hunter.io, scrape; optional name-based guesses.",
        "target_placeholder": "example.com",
        "fields": [
            {"name": "first_name", "label": "First name", "type": "text"},
            {"name": "last_name", "label": "Last name", "type": "text"},
        ],
    },

    # ---- Username ------------------------------------------------------
    "username_search": {
        "label": "Username Search",
        "category": "Username",
        "icon": "user",
        "description": "Probe 100+ platforms for a username.",
        "target_placeholder": "johndoe",
        "fields": [
            {"name": "max_concurrent", "label": "Max concurrent", "type": "int", "default": 50},
        ],
    },

    # ---- Social --------------------------------------------------------
    "social_profile": {
        "label": "Social Profile",
        "category": "Social",
        "icon": "users",
        "description": "Pull bios / followers / location from GitHub, Reddit, HN, Keybase, Medium, GitLab.",
        "target_placeholder": "johndoe",
        "fields": [
            {
                "name": "platform",
                "label": "Platform",
                "type": "select",
                "default": "auto",
                "options": ["auto", "github", "reddit", "hackernews", "gitlab", "keybase", "medium"],
            },
        ],
    },

    # ---- Credentials ---------------------------------------------------
    "creds_breach": {
        "label": "Credential Breach Search",
        "category": "Credentials",
        "icon": "shield",
        "description": "Multi-source search (HIBP, Dehashed) by email / username / domain / IP / phone.",
        "target_placeholder": "user@example.com",
        "fields": [
            {
                "name": "type",
                "label": "Search type",
                "type": "select",
                "default": "email",
                "options": ["email", "username", "domain", "ip", "phone", "password"],
            },
        ],
    },
    "creds_pastes": {
        "label": "Paste-site Monitor",
        "category": "Credentials",
        "icon": "shield",
        "description": "Look for keyword matches in public paste dumps.",
        "target_placeholder": "keyword",
        "fields": [
            {"name": "sites", "label": "Sites (CSV)", "type": "text", "default": "pastebin"},
        ],
    },

    # ---- Dark Web ------------------------------------------------------
    "darkweb_search": {
        "label": "Dark Web Search (Ahmia)",
        "category": "Dark Web",
        "icon": "moon",
        "description": "Search Ahmia.fi for .onion sites by keyword.",
        "target_placeholder": "search query",
        "fields": [
            {"name": "verify_tor", "label": "Verify .onion via Tor", "type": "bool", "default": False},
        ],
    },
    "darkweb_scan": {
        "label": "Onion Scanner",
        "category": "Dark Web",
        "icon": "moon",
        "description": "Crawl a .onion site, extract crypto addresses, PGP keys, forms.",
        "target_placeholder": "http://abc...onion",
        "fields": [
            {"name": "max_depth", "label": "Max depth", "type": "int", "default": 2},
            {"name": "max_pages", "label": "Max pages", "type": "int", "default": 50},
        ],
    },
    "darkweb_check_tor": {
        "label": "Verify Tor",
        "category": "Dark Web",
        "icon": "moon",
        "description": "Confirm the local SOCKS5 proxy works and report the exit-node IP.",
        "target_placeholder": "(target ignored)",
        "fields": [],
    },

    # ---- Telegram ------------------------------------------------------
    "telegram_search": {
        "label": "Telegram Search",
        "category": "Telegram",
        "icon": "send",
        "description": "Find Telegram channels / users by keyword.",
        "target_placeholder": "keyword",
        "fields": [],
    },
    "telegram_monitor": {
        "label": "Telegram Monitor",
        "category": "Telegram",
        "icon": "send",
        "description": "Monitor a public channel for keywords + leaked credentials / API keys.",
        "target_placeholder": "https://t.me/channel",
        "fields": [
            {"name": "keywords", "label": "Keywords (CSV)", "type": "text"},
            {"name": "detect_credentials", "label": "Detect credentials", "type": "bool", "default": True},
        ],
    },
    "telegram_profile": {
        "label": "Telegram Profile",
        "category": "Telegram",
        "icon": "send",
        "description": "Resolve usernames, phones, or group URLs to public profile data.",
        "target_placeholder": "@username | +123... | https://t.me/group",
        "fields": [
            {
                "name": "type",
                "label": "Type",
                "type": "select",
                "default": "username",
                "options": ["username", "phone", "group"],
            },
        ],
    },

    # ---- Integrations --------------------------------------------------
    "integrations_shodan": {
        "label": "Shodan",
        "category": "Integrations",
        "icon": "zap",
        "description": "Host info, dork search, DNS, exploits.",
        "target_placeholder": "1.2.3.4 or query",
        "fields": [
            {
                "name": "action",
                "label": "Action",
                "type": "select",
                "default": "host",
                "options": ["host", "search", "dns_resolve", "dns_reverse", "exploits"],
            },
        ],
    },
    "integrations_virustotal": {
        "label": "VirusTotal",
        "category": "Integrations",
        "icon": "zap",
        "description": "Domain / IP / URL / file-hash reputation.",
        "target_placeholder": "example.com",
        "fields": [
            {
                "name": "type",
                "label": "Type",
                "type": "select",
                "default": "auto",
                "options": ["auto", "domain", "ip", "url", "file"],
            },
        ],
    },
    "integrations_dehashed": {
        "label": "Dehashed",
        "category": "Integrations",
        "icon": "zap",
        "description": "Search exposed credential corpora.",
        "target_placeholder": "user@example.com",
        "fields": [
            {
                "name": "type",
                "label": "Type",
                "type": "select",
                "default": "email",
                "options": ["email", "username", "ip", "domain", "name", "phone", "password"],
            },
        ],
    },
    "integrations_hunter": {
        "label": "Hunter.io",
        "category": "Integrations",
        "icon": "zap",
        "description": "Domain email search, finder, verifier, count.",
        "target_placeholder": "example.com",
        "fields": [
            {
                "name": "action",
                "label": "Action",
                "type": "select",
                "default": "domain_search",
                "options": ["domain_search", "email_finder", "email_verifier", "email_count"],
            },
            {"name": "first_name", "label": "First name", "type": "text"},
            {"name": "last_name", "label": "Last name", "type": "text"},
        ],
    },
    "integrations_censys": {
        "label": "Censys",
        "category": "Integrations",
        "icon": "zap",
        "description": "Internet host / cert search.",
        "target_placeholder": "1.2.3.4",
        "fields": [
            {
                "name": "action",
                "label": "Action",
                "type": "select",
                "default": "hosts",
                "options": ["hosts", "certificates", "host_details", "view"],
            },
        ],
    },
    "integrations_greynoise": {
        "label": "GreyNoise",
        "category": "Integrations",
        "icon": "zap",
        "description": "IP noise / RIOT classification.",
        "target_placeholder": "1.2.3.4",
        "fields": [
            {
                "name": "action",
                "label": "Action",
                "type": "select",
                "default": "ip",
                "options": ["ip", "riot", "gnql", "context"],
            },
        ],
    },

    # ---- Phone ---------------------------------------------------------
    "phone_lookup": {
        "label": "Phone Lookup",
        "category": "Phone",
        "icon": "phone",
        "description": "Carrier, region, line type, reputation, OSINT sources.",
        "target_placeholder": "+15551234567",
        "fields": [],
    },

    # ---- Integrations (extras) -----------------------------------------
    "hibp": {
        "label": "Have I Been Pwned",
        "category": "Integrations",
        "icon": "zap",
        "description": "Authenticated HIBP breach + paste lookup.",
        "target_placeholder": "user@example.com",
        "fields": [],
    },
    "xposedornot": {
        "label": "XposedOrNot",
        "category": "Integrations",
        "icon": "zap",
        "description": "Free breach lookup (no key required).",
        "target_placeholder": "user@example.com",
        "fields": [],
    },
    "intelx": {
        "label": "Intelligence X",
        "category": "Integrations",
        "icon": "zap",
        "description": "Leaks, darknet, public document indices.",
        "target_placeholder": "search term",
        "fields": [],
    },
    "ipinfo": {
        "label": "IPinfo",
        "category": "Integrations",
        "icon": "zap",
        "description": "ASN, geolocation, abuse contacts.",
        "target_placeholder": "1.2.3.4",
        "fields": [],
    },
    "urlscan": {
        "label": "urlscan.io",
        "category": "Integrations",
        "icon": "zap",
        "description": "URL / domain DOM, screenshots, IOCs.",
        "target_placeholder": "https://example.com",
        "fields": [],
    },
    "netlas": {
        "label": "Netlas",
        "category": "Integrations",
        "icon": "zap",
        "description": "Attack-surface and infrastructure search.",
        "target_placeholder": "1.2.3.4 or query",
        "fields": [],
    },
    "fofa": {
        "label": "FOFA",
        "category": "Integrations",
        "icon": "zap",
        "description": "Asset discovery engine (Chinese internet-wide scanner).",
        "target_placeholder": "query",
        "fields": [],
    },
    "pimeyes": {
        "label": "PimEyes",
        "category": "Integrations",
        "icon": "zap",
        "description": "Reverse face image search (paid).",
        "target_placeholder": "image URL",
        "fields": [],
    },
    "deepl": {
        "label": "DeepL Translate",
        "category": "Integrations",
        "icon": "zap",
        "description": "High-quality machine translation.",
        "target_placeholder": "text to translate",
        "fields": [
            {"name": "target_lang", "label": "Target language", "type": "text", "default": "EN"},
        ],
    },

    # ---- Free / no-key integrations ------------------------------------
    "hudson_rock": {
        "label": "Hudson Rock",
        "category": "Free Tools",
        "icon": "shield",
        "description": "Stealer-log infections by email or domain (free tier).",
        "target_placeholder": "user@example.com",
        "fields": [],
    },
    "wayback": {
        "label": "Wayback Machine",
        "category": "Free Tools",
        "icon": "archive",
        "description": "Internet Archive snapshots for a URL or domain.",
        "target_placeholder": "example.com",
        "fields": [],
    },
    "vin_nhtsa": {
        "label": "VIN Decoder",
        "category": "Free Tools",
        "icon": "car",
        "description": "Decode any North American VIN (NHTSA).",
        "target_placeholder": "1HGCM82633A123456",
        "fields": [],
    },
    "forebears": {
        "label": "Forebears Surname",
        "category": "Free Tools",
        "icon": "users",
        "description": "Surname distribution (best-effort).",
        "target_placeholder": "Smith",
        "fields": [],
    },
    "bellingcat_osm": {
        "label": "Bellingcat OSM Search",
        "category": "Free Tools",
        "icon": "map",
        "description": "OpenStreetMap / Nominatim feature search.",
        "target_placeholder": "place or feature",
        "fields": [],
    },
    "companies_house": {
        "label": "UK Companies House",
        "category": "Free Tools",
        "icon": "briefcase",
        "description": "UK company registry search (free API key).",
        "target_placeholder": "company name",
        "fields": [],
    },
}


def grouped_modules() -> dict[str, list[dict[str, Any]]]:
    """Return modules grouped by category, in display order."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for name, meta in MODULES_META.items():
        groups.setdefault(meta["category"], []).append({"name": name, **meta})
    return groups


def coerce_kwargs(meta_fields: list[dict[str, Any]], form: dict[str, str]) -> dict[str, Any]:
    """Convert form values to typed kwargs based on a module's field metadata.

    Empty strings are dropped (so the module sees its own default).
    """
    kwargs: dict[str, Any] = {}
    for field in meta_fields:
        name = field["name"]
        ftype = field.get("type", "text")
        raw = form.get(name)

        if ftype == "bool":
            kwargs[name] = name in form and form[name] not in ("", "0", "false", "False")
            continue

        if raw is None or raw == "":
            continue

        if ftype == "int":
            try:
                kwargs[name] = int(raw)
            except (TypeError, ValueError):
                continue
        elif ftype == "select":
            kwargs[name] = raw
        elif name == "sites":
            kwargs[name] = [s.strip() for s in raw.split(",") if s.strip()]
        elif name == "keywords":
            kwargs[name] = [s.strip() for s in raw.split(",") if s.strip()]
        else:
            kwargs[name] = raw
    return kwargs
