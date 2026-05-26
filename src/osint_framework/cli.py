"""0x3 OSINT Framework - Rich CLI with organized subcommands."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from .core.config import Config
from .core.engine import OSINTEngine
from .modules_registry import register_all_modules

app = typer.Typer(
    name="0x3-osint",
    help="Professional-grade OSINT Framework",
    rich_markup_mode="rich",
    no_args_is_help=True,
)
console = Console()

# Domain Intelligence
domain_app = typer.Typer(help="Domain intelligence gathering")
app.add_typer(domain_app, name="domain")

# Email OSINT
email_app = typer.Typer(help="Email OSINT and verification")
app.add_typer(email_app, name="email")

# Username Enumeration
username_app = typer.Typer(help="Username enumeration across platforms")
app.add_typer(username_app, name="username")

# Social Media
social_app = typer.Typer(help="Social media profiling")
app.add_typer(social_app, name="social")

# Credentials
creds_app = typer.Typer(help="Credential breach monitoring")
app.add_typer(creds_app, name="creds")

# Dark Web
darkweb_app = typer.Typer(help="Dark web intelligence")
app.add_typer(darkweb_app, name="darkweb")

# Telegram
telegram_app = typer.Typer(help="Telegram intelligence")
app.add_typer(telegram_app, name="telegram")

# Integrations
integrations_app = typer.Typer(help="External API integrations")
app.add_typer(integrations_app, name="integrations")


def _get_config() -> Config:
    """Load configuration from default locations."""
    config_paths = [
        Path.home() / ".0x3" / "config.yaml",
        Path("config/default.yaml"),
    ]
    for path in config_paths:
        if path.exists():
            return Config.from_yaml(path)
    return Config()


def _register_modules(engine: OSINTEngine, config: Config) -> None:
    """Register all OSINT modules with the engine."""
    register_all_modules(engine, config)


def _display_result(result: dict, output_format: str = "rich") -> None:
    """Display results in the specified format."""
    if output_format == "json":
        console.print_json(json.dumps(result, default=str))
    elif output_format == "table":
        if isinstance(result.get("data"), list) and result["data"]:
            table = Table(title=f"Results: {result.get('module', 'Unknown')}")
            for key in result["data"][0].keys():
                table.add_column(str(key), overflow="fold")
            for row in result["data"]:
                table.add_row(*[str(v) for v in row.values()])
            console.print(table)
        else:
            console.print(result)
    elif output_format == "tree":
        tree = Tree(f"[bold]{result.get('module', 'Result')}[/bold]")
        _add_to_tree(tree, result.get("data", {}))
        console.print(tree)
    else:
        console.print(Panel.fit(str(result), title=result.get("module", "Result")))


def _add_to_tree(tree: Tree, data: dict | list) -> None:
    """Recursively add data to a Rich tree."""
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, (dict, list)):
                branch = tree.add(f"[cyan]{key}[/cyan]")
                _add_to_tree(branch, value)
            else:
                tree.add(f"[green]{key}[/green]: {value}")
    elif isinstance(data, list):
        for i, item in enumerate(data):
            if isinstance(item, (dict, list)):
                branch = tree.add(f"[yellow][{i}][/yellow]")
                _add_to_tree(branch, item)
            else:
                tree.add(f"[green][{i}][/green]: {item}")


# ============== DOMAIN COMMANDS ==============

@domain_app.command("whois")
def domain_whois(
    target: str = typer.Argument(..., help="Domain to investigate"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format: json, table, tree, rich"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """WHOIS registration data — registrar, dates, name servers, registrant info."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("domain_whois", target)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@domain_app.command("dns")
def domain_dns(
    target: str = typer.Argument(..., help="Domain to investigate"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Full DNS enumeration — A, AAAA, MX, NS, TXT, SOA, CNAME, SRV + AXFR check."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("domain_dns", target)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@domain_app.command("subdomains")
def domain_subdomains(
    target: str = typer.Argument(..., help="Domain to investigate"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    wordlist: Optional[str] = typer.Option(None, "--wordlist", "-w", help="Custom wordlist file"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Subdomain discovery via DNS brute force, crt.sh CT logs, passive DNS."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        kwargs = {}
        if wordlist:
            with open(wordlist) as f:
                kwargs["wordlist"] = [line.strip() for line in f if line.strip()]
        result = await engine.execute("domain_subdomains", target, **kwargs)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@domain_app.command("ssl")
def domain_ssl(
    target: str = typer.Argument(..., help="Domain to investigate"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    port: int = typer.Option(443, "--port", "-p", help="SSL port"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """SSL/TLS certificate analysis — issuer, SANs, validity, chain, fingerprints."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("domain_ssl", target, port=port)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@domain_app.command("geolocate")
def domain_geolocate(
    target: str = typer.Argument(..., help="Domain or IP to geolocate"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """IP/domain geolocation — country, city, ISP, ASN, proxy/hosting detection."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("domain_geolocate", target)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== EMAIL COMMANDS ==============

@email_app.command("validate")
def email_validate(
    target: str = typer.Argument(..., help="Email to validate"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    verify_smtp: bool = typer.Option(True, "--verify-smtp/--no-verify-smtp", help="SMTP verification"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Format validation, MX check, SMTP verification, disposable email detection."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("email_validate", target, verify_smtp=verify_smtp)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@email_app.command("breach")
def email_breach(
    target: str = typer.Argument(..., help="Email to check for breaches"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Breach lookup via HIBP API and XposedOrNot fallback."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("email_breach", target)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@email_app.command("enumerate")
def email_enumerate(
    target: str = typer.Argument(..., help="Domain to enumerate emails for"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    first_name: Optional[str] = typer.Option(None, "--first-name", "-f", help="First name for pattern generation"),
    last_name: Optional[str] = typer.Option(None, "--last-name", "-l", help="Last name for pattern generation"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Email discovery for domain — patterns, Hunter.io, web scraping, common prefixes."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        kwargs = {}
        if first_name and last_name:
            kwargs["first_name"] = first_name
            kwargs["last_name"] = last_name
        result = await engine.execute("email_enumerate", target, **kwargs)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== USERNAME COMMANDS ==============

@username_app.command("search")
def username_search(
    target: str = typer.Argument(..., help="Username to search for"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    platforms: Optional[str] = typer.Option(None, "--platforms", "-p", help="Comma-separated platform list"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Check username existence across 54+ platforms — async, fast, accurate."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        kwargs = {}
        if platforms:
            kwargs["platforms"] = platforms.split(",")
        result = await engine.execute("username_search", target, **kwargs)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== SOCIAL COMMANDS ==============

@social_app.command("profile")
def social_profile(
    target: str = typer.Argument(..., help="Username or profile URL"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    platform: str = typer.Option("auto", "--platform", help="Platform: auto, github, reddit, hackernews, gitlab, keybase, medium"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Multi-platform profiler — extracts bios, followers, locations, links."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("social_profile", target, platform=platform)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== CREDENTIALS COMMANDS ==============

@creds_app.command("breach")
def creds_breach(
    target: str = typer.Argument(..., help="Target to search (email, username, domain, IP, phone)"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    search_type: str = typer.Option("email", "--type", "-t", help="Search type: email, username, domain, ip, phone, password"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Multi-source breach search — HIBP + Dehashed APIs."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("creds_breach", target, type=search_type)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@creds_app.command("pastes")
def creds_pastes(
    target: str = typer.Argument(..., help="Keywords to monitor in pastes"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    sites: str = typer.Option("pastebin", "--sites", "-s", help="Comma-separated paste sites"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Monitor paste sites for keyword matches — exposed credentials, sensitive data."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("creds_pastes", target, sites=sites.split(","))
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== DARK WEB COMMANDS ==============

@darkweb_app.command("search")
def darkweb_search(
    target: str = typer.Argument(..., help="Query to search on dark web"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    verify_tor: bool = typer.Option(False, "--verify-tor", help="Verify .onion URLs via Tor"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Search dark web via Ahmia.fi — returns onion URLs, titles, descriptions."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("darkweb_search", target, verify_tor=verify_tor)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@darkweb_app.command("scan")
def darkweb_scan(
    target: str = typer.Argument(..., help=".onion URL to scan"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    max_depth: int = typer.Option(2, "--max-depth", "-d", help="Max crawl depth"),
    max_pages: int = typer.Option(50, "--max-pages", "-p", help="Max pages to scan"),
    tor: bool = typer.Option(True, "--tor", help="Tor required for dark web"),
):
    """Scan/crawl .onion sites — extracts data, crypto addresses, PGP keys, forms."""
    async def run():
        config = _get_config()
        config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("darkweb_scan", target, max_depth=max_depth, max_pages=max_pages)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@darkweb_app.command("check-tor")
def darkweb_check_tor(
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
):
    """Verify Tor connectivity — confirms SOCKS5 proxy, shows exit node IP."""
    async def run():
        config = _get_config()
        config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("darkweb_check_tor", "")
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== TELEGRAM COMMANDS ==============

@telegram_app.command("search")
def telegram_search(
    target: str = typer.Argument(..., help="Keyword to search"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Search for Telegram channels and users by keyword."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("telegram_search", target)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@telegram_app.command("monitor")
def telegram_monitor(
    target: str = typer.Argument(..., help="Channel URL to monitor"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    keywords: str = typer.Option("", "--keywords", "-k", help="Comma-separated keywords"),
    detect_credentials: bool = typer.Option(True, "--detect-credentials", help="Detect credential patterns"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Monitor public channels for keywords — detects credentials, API keys, crypto addresses."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        kw = keywords.split(",") if keywords else [target]
        result = await engine.execute("telegram_monitor", target, keywords=kw, channel_url=target, detect_credentials=detect_credentials)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@telegram_app.command("profile")
def telegram_profile(
    target: str = typer.Argument(..., help="Username, phone, or group URL"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    search_type: str = typer.Option("username", "--type", "-t", help="Type: username, phone, group"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """User/phone OSINT — registration check, profile resolution, group enumeration."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("telegram_profile", target, type=search_type)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== INTEGRATIONS COMMANDS ==============

@integrations_app.command("shodan")
def integrations_shodan(
    target: str = typer.Argument(..., help="IP, domain, or query"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    action: str = typer.Option("host", "--action", "-a", help="Action: host, search, dns_resolve, dns_reverse, exploits"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Shodan — host lookup, dork search, DNS, exploits."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("integrations_shodan", target, action=action)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@integrations_app.command("virustotal")
def integrations_virustotal(
    target: str = typer.Argument(..., help="Domain, IP, URL, or file hash"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    target_type: str = typer.Option("auto", "--type", "-t", help="Type: auto, domain, ip, url, file"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """VirusTotal — domain/IP reputation, URL scanning, file hash AV results."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("integrations_virustotal", target, type=target_type)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@integrations_app.command("dehashed")
def integrations_dehashed(
    target: str = typer.Argument(..., help="Search query"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    search_type: str = typer.Option("email", "--type", "-t", help="Type: email, username, ip, domain, name, phone, password"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Dehashed — credential breach search across exposed databases."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("integrations_dehashed", target, type=search_type)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@integrations_app.command("hunter")
def integrations_hunter(
    target: str = typer.Argument(..., help="Domain, email, or query"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    action: str = typer.Option("domain_search", "--action", "-a", help="Action: domain_search, email_finder, email_verifier, email_count"),
    first_name: Optional[str] = typer.Option(None, "--first-name", "-f"),
    last_name: Optional[str] = typer.Option(None, "--last-name", "-l"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Hunter.io — domain email search, email finder, verifier, count."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        kwargs = {"action": action}
        if first_name and last_name:
            kwargs["first_name"] = first_name
            kwargs["last_name"] = last_name
        result = await engine.execute("integrations_hunter", target, **kwargs)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@integrations_app.command("censys")
def integrations_censys(
    target: str = typer.Argument(..., help="IP, query, or certificate hash"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    action: str = typer.Option("hosts", "--action", "-a", help="Action: hosts, certificates, host_details, view"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Censys — internet host/cert search, detailed service info, change tracking."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("integrations_censys", target, action=action)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())

@integrations_app.command("greynoise")
def integrations_greynoise(
    target: str = typer.Argument(..., help="IP or GNQL query"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    action: str = typer.Option("ip", "--action", "-a", help="Action: ip, riot, gnql, context"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """GreyNoise — IP noise/RIOT classification, internet-wide scanning detection."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)
        result = await engine.execute("integrations_greynoise", target, action=action)
        _display_result(result.to_dict(), output)
        await engine.close()
    asyncio.run(run())


# ============== MAIN COMMANDS ==============

@app.command("list-modules")
def list_modules():
    """List all available OSINT modules."""
    config = _get_config()
    engine = OSINTEngine(config)
    _register_modules(engine, config)

    modules = engine.get_available_modules()
    table = Table(title="Available OSINT Modules", show_header=True, header_style="bold magenta")
    table.add_column("Module", style="cyan", no_wrap=True)
    table.add_column("Description", style="green")

    for name, desc in sorted(modules.items()):
        table.add_row(name, desc.split("\n")[0] if desc else "No description")

    console.print(table)

@app.command("batch")
def batch_run(
    config_file: str = typer.Argument(..., help="JSON file with batch tasks"),
    output: str = typer.Option("rich", "--output", "-o", help="Output format"),
    tor: bool = typer.Option(False, "--tor", help="Route through Tor"),
):
    """Run multiple OSINT tasks from a JSON configuration file."""
    async def run():
        config = _get_config()
        if tor:
            config.tor.enabled = True
        engine = OSINTEngine(config)
        _register_modules(engine, config)

        with open(config_file) as f:
            tasks_config = json.load(f)

        tasks = [
            (t["module"], t["target"], t.get("kwargs", {}))
            for t in tasks_config.get("tasks", [])
        ]

        results = await engine.execute_batch(tasks, progress=True)

        for result in results:
            _display_result(result.to_dict(), output)

        await engine.close()
    asyncio.run(run())

# Remove the default callback that causes issues - let typer handle it naturally
# We define a standalone version command instead

@app.command("version")
def version_cmd():
    """Show version information."""
    console.print("0x3 OSINT Framework v1.0.0")
    raise typer.Exit(0)


def main_entry():
    """Entry point that handles all exceptions gracefully."""
    import sys
    try:
        app()
    except typer.Exit as e:
        sys.exit(e.exit_code if e.exit_code is not None else 0)
    except SystemExit as e:
        sys.exit(e.code if hasattr(e, 'code') and e.code is not None else 0)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)
