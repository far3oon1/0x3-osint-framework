"""Central registry that wires every OSINT module into the engine.

Used by the CLI, the REST API server, and the web portal so they all
expose the same module surface.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .modules.credentials.breach import CredsBreachModule
from .modules.credentials.pastes import CredsPastesModule
from .modules.darkweb.scan import DarkwebScanModule
from .modules.darkweb.search import DarkwebSearchModule
from .modules.darkweb.tor import DarkwebTorModule
from .modules.domain.dns import DNSModule
from .modules.domain.geolocate import GeolocateModule
from .modules.domain.ssl import SSLModule
from .modules.domain.subdomains import SubdomainModule
from .modules.domain.whois import WhoisModule
from .modules.email.breach import EmailBreachModule
from .modules.email.enumerate import EmailEnumerateModule
from .modules.email.validate import EmailValidateModule
from .modules.integrations.bellingcat_osm import BellingcatOsmModule
from .modules.integrations.censys import CensysModule
from .modules.integrations.companies_house import CompaniesHouseModule
from .modules.integrations.deepl import DeeplModule
from .modules.integrations.dehashed import DehashedModule
from .modules.integrations.fofa import FofaModule
from .modules.integrations.forebears import ForebearsModule
from .modules.integrations.greynoise import GreyNoiseModule
from .modules.integrations.hibp import HibpModule
from .modules.integrations.hudson_rock import HudsonRockModule
from .modules.integrations.hunter import HunterModule
from .modules.integrations.intelx import IntelxModule
from .modules.integrations.ipinfo import IpinfoModule
from .modules.integrations.netlas import NetlasModule
from .modules.integrations.pimeyes import PimeyesModule
from .modules.integrations.shodan import ShodanModule
from .modules.integrations.urlscan import UrlscanModule
from .modules.integrations.vin_nhtsa import VinNhtsaModule
from .modules.integrations.virustotal import VirusTotalModule
from .modules.integrations.wayback import WaybackModule
from .modules.integrations.xposedornot import XposedOrNotModule
from .modules.phone.lookup import PhoneLookupModule
from .modules.social.profile import SocialProfileModule
from .modules.telegram.monitor import TelegramMonitorModule
from .modules.telegram.profile import TelegramProfileModule
from .modules.telegram.search import TelegramSearchModule
from .modules.username.search import UsernameSearchModule

if TYPE_CHECKING:
    from .core.config import Config
    from .core.engine import OSINTEngine


def build_modules(config: "Config") -> list:
    """Instantiate every OSINT module with the given config."""
    return [
        # Domain
        WhoisModule(config),
        DNSModule(config),
        SubdomainModule(config),
        SSLModule(config),
        GeolocateModule(config),
        # Email
        EmailValidateModule(config),
        EmailBreachModule(config),
        EmailEnumerateModule(config),
        # Username / Social
        UsernameSearchModule(config),
        SocialProfileModule(config),
        # Phone
        PhoneLookupModule(config),
        # Credentials
        CredsBreachModule(config),
        CredsPastesModule(config),
        # Dark Web
        DarkwebSearchModule(config),
        DarkwebScanModule(config),
        DarkwebTorModule(config),
        # Telegram
        TelegramSearchModule(config),
        TelegramMonitorModule(config),
        TelegramProfileModule(config),
        # Integrations — premium APIs
        ShodanModule(config),
        VirusTotalModule(config),
        DehashedModule(config),
        HunterModule(config),
        CensysModule(config),
        GreyNoiseModule(config),
        HibpModule(config),
        IntelxModule(config),
        IpinfoModule(config),
        UrlscanModule(config),
        NetlasModule(config),
        FofaModule(config),
        PimeyesModule(config),
        DeeplModule(config),
        # Integrations — free / no key
        XposedOrNotModule(config),
        HudsonRockModule(config),
        WaybackModule(config),
        VinNhtsaModule(config),
        ForebearsModule(config),
        BellingcatOsmModule(config),
        CompaniesHouseModule(config),
    ]


def register_all_modules(engine: "OSINTEngine", config: "Config") -> None:
    """Instantiate every module and register it with the engine."""
    for module in build_modules(config):
        engine.register_module(module.name, module)
