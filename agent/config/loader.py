"""Load and validate config.yaml.

Relative paths in the config are resolved against the folder that holds the
config file, so the agent behaves the same whatever folder it is started from
(important once it runs as a Windows service).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator


class ConfigError(Exception):
    """Raised when config.yaml is missing or invalid."""


class AgentSection(BaseModel):
    id_file: Path = Path("data/agent_id")
    hostname: Optional[str] = None        # override the name shown on the dashboard
    log_file: Path = Path("data/agent.log")
    log_level: str = "INFO"

    @field_validator("log_level")
    @classmethod
    def _valid_level(cls, v: str) -> str:
        v = v.upper()
        if v not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("log_level must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        return v


class ServerSection(BaseModel):
    # Full OTLP/HTTP logs URL, for example https://localhost:4318/v1/logs
    endpoint: str
    # CA certificate used to verify the Collector's TLS certificate
    ca_cert: Path
    # Name of the environment variable that holds the bearer token
    token_env: str = "DLP_AGENT_TOKEN"
    # Token written directly in the file (not recommended; env var wins)
    token: Optional[str] = None
    # mTLS (optional): this laptop's certificate + key. If not set, the agent uses
    # clients/<hostname>.crt/.key next to ca_cert when they exist.
    client_cert: Optional[Path] = None
    client_key: Optional[Path] = None
    timeout_seconds: float = Field(default=10, gt=0, le=120)

    @field_validator("endpoint")
    @classmethod
    def _https_only(cls, v: str) -> str:
        if not v.startswith("https://"):
            raise ValueError("endpoint must start with https:// (TLS is required)")
        return v.rstrip("/")


class BufferSection(BaseModel):
    path: Path = Path("data/buffer.db")
    max_events: int = Field(default=100_000, gt=0)
    batch_size: int = Field(default=200, gt=0, le=5000)
    retry_max_seconds: float = Field(default=300, ge=1, le=3600)


class IntervalsSection(BaseModel):
    app_inventory_seconds: int = Field(default=900, ge=10)
    process_scan_seconds: int = Field(default=60, ge=5)
    heartbeat_seconds: int = Field(default=60, ge=5)
    app_full_snapshot_seconds: int = Field(default=86400, ge=60)
    user_accounts_seconds: int = Field(default=300, ge=30)


class AgentConfig(BaseModel):
    agent: AgentSection = AgentSection()
    server: ServerSection
    buffer: BufferSection = BufferSection()
    intervals: IntervalsSection = IntervalsSection()
    watched_folders: list[Path] = []     # older setting; policy.yaml watched_folders is used now
    policy_file: Path = Path("policy.yaml")

    # Set by load_config, not read from the file
    config_dir: Path = Path(".")

    def resolve(self, p: Path) -> Path:
        """Turn a path from the config into an absolute path."""
        p = Path(os.path.expandvars(str(p))).expanduser()
        return p if p.is_absolute() else (self.config_dir / p).resolve()

    def get_token(self) -> str:
        token = os.environ.get(self.server.token_env) or self.server.token
        if not token:
            raise ConfigError(
                f"No auth token found. Set the {self.server.token_env} environment variable."
            )
        return token


def load_config(path: str | Path) -> AgentConfig:
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"Config file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"config.yaml is not valid YAML: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError("config.yaml must contain a mapping at the top level")
    try:
        cfg = AgentConfig(**raw)
    except ValidationError as e:
        raise ConfigError(f"config.yaml is invalid:\n{e}") from e
    cfg.config_dir = path.resolve().parent
    return cfg
