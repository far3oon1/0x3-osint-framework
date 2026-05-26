"""0x3 OSINT Framework — Professional-grade OSINT toolkit.

A comprehensive open source intelligence framework with 50+ modules covering
domain intelligence, email OSINT, username enumeration, social media profiling,
credential breach monitoring, dark web intelligence, Telegram analysis, and
external API integrations (Shodan, VirusTotal, Dehashed, Hunter, Censys, GreyNoise).
"""

__version__ = "1.0.0"
__author__ = "0x3 Security"
__license__ = "MIT"

from .core.engine import OSINTEngine
from .core.config import Config
from .core.base import BaseOSINTModule

__all__ = ["OSINTEngine", "Config", "BaseOSINTModule"]
