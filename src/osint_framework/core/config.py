"""Configuration management for 0x3 OSINT Framework."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class HTTPConfig(BaseModel):
    user_agent_rotation: bool = True
    user_agents: list[str] = Field(default_factory=list)
    request_timeout: int = 30
    max_redirects: int = 5
    verify_ssl: bool = True
    http2: bool = True


class RateLimitConfig(BaseModel):
    enabled: bool = True
    default_rate: float = 1.0
    burst_size: int = 5
    per_domain: dict[str, float] = Field(default_factory=dict)


class CacheConfig(BaseModel):
    enabled: bool = True
    backend: str = "sqlite"
    ttl: int = 3600
    max_size: int = 10000


class TorConfig(BaseModel):
    enabled: bool = False
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 9050
    control_port: int = 9051
    control_password: str | None = None
    auto_rotate: bool = False
    rotate_interval: int = 300


class CORSConfig(BaseModel):
    enabled: bool = True
    origins: list[str] = Field(default_factory=lambda: ["*"])


class APIConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8443
    workers: int = 4
    ssl_enabled: bool = False
    auth_enabled: bool = True
    rate_limit: int = 60
    auth_api_key_header: str = "X-API-Key"
    cors: CORSConfig = Field(default_factory=CORSConfig)


class OutputConfig(BaseModel):
    default_format: str = "rich"
    supported_formats: list[str] = Field(
        default_factory=lambda: ["json", "csv", "table", "html", "pdf", "rich"]
    )
    color_scheme: str = "auto"
    timestamp_format: str = "%Y-%m-%d %H:%M:%S UTC"


class LoggingConfig(BaseModel):
    level: str = "INFO"
    format: str = "structured"
    file: str | None = None
    max_size: str = "10MB"
    backup_count: int = 5


class ReportingConfig(BaseModel):
    templates_dir: str = "templates"
    default_template: str = "default"
    include_metadata: bool = True
    include_timestamps: bool = True


class Config(BaseSettings):
    """Main configuration class."""

    model_config = SettingsConfigDict(
        env_prefix="OSINT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    name: str = "0x3 OSINT Framework"
    version: str = "1.0.0"
    max_workers: int = 10
    timeout: int = 30
    retries: int = 3
    debug: bool = False

    http: HTTPConfig = Field(default_factory=HTTPConfig)
    rate_limiting: RateLimitConfig = Field(default_factory=RateLimitConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    tor: TorConfig = Field(default_factory=TorConfig)
    api: APIConfig = Field(default_factory=APIConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)

    modules: dict[str, Any] = Field(default_factory=lambda: {
        "domain": {"dns_servers": ["8.8.8.8", "1.1.1.1", "9.9.9.9"]},
        "email": {},
        "username": {},
        "social": {},
        "credentials": {},
        "darkweb": {},
        "telegram": {},
        "integrations": {},
    })

    # API Keys (env: OSINT_SHODAN_API_KEY, etc.)
    shodan_api_key: str | None = None
    virustotal_api_key: str | None = None
    dehashed_api_key: str | None = None
    hunter_api_key: str | None = None
    censys_api_id: str | None = None
    censys_api_secret: str | None = None
    greynoise_api_key: str | None = None
    hibp_api_key: str | None = None
    intelx_api_key: str | None = None

    # Portal auth (env: OSINT_PORTAL_USERNAME / OSINT_PORTAL_PASSWORD)
    portal_username: str = "admin"
    portal_password: str = "change-me"
    portal_secret_key: str = "change-me-to-a-long-random-string"

    @classmethod
    def from_yaml(cls, path: str | Path) -> Config:
        """Load configuration from YAML.

        Maps nested YAML sections (`framework:`, `output:`, `logging:`,
        `reporting:`) into the flat Config model.
        """
        path = Path(path)
        if not path.exists():
            return cls()

        with open(path, encoding="utf-8") as f:
            data: dict[str, Any] = yaml.safe_load(f) or {}

        # Hoist `framework:` block to top level (name, version, max_workers, ...).
        framework = data.pop("framework", None)
        if isinstance(framework, dict):
            for key, value in framework.items():
                data.setdefault(key, value)

        return cls(**data)

    def to_yaml(self, path: str | Path) -> None:
        """Save configuration to YAML file."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            yaml.dump(self.model_dump(), f, default_flow_style=False, sort_keys=False)
