"""Daemon configuration: built-in defaults, an optional INI file, then CLI overrides.

The INI file uses sections purely for readability; every key maps to exactly one
field of :class:`Config`. Unknown sections or keys are rejected so that typos do
not silently fall back to defaults.
"""
from __future__ import annotations

import configparser
import dataclasses
import os
from dataclasses import dataclass, field

DEFAULT_CONFIG_PATH = "/etc/mirage/mirage.conf"

# Shorter names accepted inside their section, e.g. "[sensor] mode".
ALIASES = {("sensor", "mode"): "sensor_mode", ("credentials", "mode"): "credential_mode",
           ("credentials", "key_file"): "credential_key_file"}


class ConfigError(ValueError):
    """Raised for invalid configuration values."""


def _section(name, default=None, factory=None):
    meta = {"section": name}
    if factory is not None:
        return field(default_factory=factory, metadata=meta)
    return field(default=default, metadata=meta)


@dataclass
class Config:
    # [daemon]
    log_level: str = _section("daemon", "INFO")
    color: bool = _section("daemon", True)
    health_file: str = _section("daemon", "/run/mirage/health.json")
    health_interval: int = _section("daemon", 10)
    # [sensor]
    sensor_mode: str = _section("sensor", "auto")
    interface: str = _section("sensor", "any")
    # [decoys]
    bind: list = _section("decoys", factory=lambda: ["0.0.0.0", "::"])
    ssh_port: int = _section("decoys", 2222)
    ftp_port: int = _section("decoys", 2121)
    telnet_port: int = _section("decoys", 2323)
    http_port: int = _section("decoys", 8080)
    # [profiler]
    tarpit_threshold: float = _section("profiler", 0.35)
    block_threshold: float = _section("profiler", 0.70)
    # [ips]
    backend: str = _section("ips", "iptables")
    live: bool = _section("ips", False)
    safe: list = _section("ips", factory=lambda: ["127.0.0.1", "::1"])
    ignore: list = _section("ips", factory=list)
    protect_infrastructure: bool = _section("ips", True)
    syn_block_ttl: int = _section("ips", 0)
    max_blocks: int = _section("ips", 1000)
    # [credentials]
    credential_mode: str = _section("credentials", "hmac")
    credential_key_file: str = _section("credentials", "")
    hash_usernames: bool = _section("credentials", False)
    # [limits]
    max_sources: int = _section("limits", 10000)
    profile_idle_ttl: int = _section("limits", 3600)
    queue_size: int = _section("limits", 10000)
    max_sessions: int = _section("limits", 256)
    max_sessions_per_source: int = _section("limits", 16)
    # [vault]
    log_file: str = _section("vault", "/var/lib/mirage/events.jsonl")
    pki_dir: str = _section("vault", "/etc/mirage/pki")
    checkpoint_every: int = _section("vault", 5)
    checkpoint_interval: int = _section("vault", 30)
    checkpoint_mirror: str = _section("vault", "")
    checkpoint_syslog: bool = _section("vault", False)
    cert_warn_days: int = _section("vault", 30)
    fsync: bool = _section("vault", True)

    @property
    def decoy_ports(self) -> dict:
        """Mapping of port -> service name."""
        return {self.ssh_port: "ssh", self.ftp_port: "ftp",
                self.telnet_port: "telnet", self.http_port: "http"}

    def validate(self) -> "Config":
        ports = [self.ssh_port, self.ftp_port, self.telnet_port, self.http_port]
        if len(set(ports)) != len(ports):
            raise ConfigError("decoy ports must be distinct")
        for p in ports:
            if not 1 <= p <= 65535:
                raise ConfigError(f"invalid port {p}")
        if self.backend not in ("iptables", "firewalld"):
            raise ConfigError(f"unknown backend {self.backend!r}")
        if not 0 < self.tarpit_threshold <= self.block_threshold <= 1:
            raise ConfigError("require 0 < tarpit_threshold <= block_threshold <= 1")
        if self.checkpoint_every < 1 or self.checkpoint_interval < 1:
            raise ConfigError("checkpoint_every and checkpoint_interval must be >= 1")
        if self.log_level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR"):
            raise ConfigError(f"invalid log_level {self.log_level!r}")
        if self.credential_mode not in ("hmac", "length"):
            raise ConfigError("credential_mode must be 'hmac' or 'length'")
        from .ips import parse_networks  # local import: avoid a cycle at module load

        for name in ("safe", "ignore"):
            try:
                parse_networks(getattr(self, name))
            except ValueError as e:
                raise ConfigError(f"invalid address in {name}: {e}") from None
        for name in ("max_sources", "profile_idle_ttl", "queue_size", "max_sessions",
                     "max_sessions_per_source"):
            if getattr(self, name) < 1:
                raise ConfigError(f"{name} must be >= 1")
        if self.syn_block_ttl < 0 or self.max_blocks < 1:
            raise ConfigError("syn_block_ttl must be >= 0 and max_blocks >= 1")
        if self.sensor_mode not in ("auto", "required", "off"):
            raise ConfigError("sensor_mode must be auto, required or off")
        if self.health_interval < 1:
            raise ConfigError("health_interval must be >= 1")
        if not self.bind:
            raise ConfigError("at least one bind address is required")
        return self


def _convert(name: str, default, raw: str):
    try:
        if isinstance(default, bool):
            v = raw.strip().lower()
            if v in ("1", "true", "yes", "on"):
                return True
            if v in ("0", "false", "no", "off"):
                return False
            raise ValueError(raw)
        if isinstance(default, int):
            return int(raw)
        if isinstance(default, float):
            return float(raw)
        if isinstance(default, list):
            return raw.split()
        return raw.strip()
    except ValueError:
        raise ConfigError(f"invalid value for {name}: {raw!r}") from None


def load(path: str | None = None, overrides: dict | None = None) -> Config:
    """Build a Config from defaults, an optional INI file and explicit overrides.

    If *path* is None, :data:`DEFAULT_CONFIG_PATH` is used when it exists.
    Overrides whose value is None are ignored.
    """
    cfg = Config()
    fields = {f.name: f for f in dataclasses.fields(Config)}
    if path is None and os.path.exists(DEFAULT_CONFIG_PATH):
        path = DEFAULT_CONFIG_PATH
    if path is not None:
        parser = configparser.ConfigParser(interpolation=None)
        if not parser.read(path):
            raise ConfigError(f"cannot read config file {path}")
        for section in parser.sections():
            for key, raw in parser.items(section):
                key = ALIASES.get((section, key), key)
                f = fields.get(key)
                if f is None or f.metadata.get("section") != section:
                    raise ConfigError(f"unknown option [{section}] {key}")
                setattr(cfg, key, _convert(key, getattr(cfg, key), raw))
    for key, value in (overrides or {}).items():
        if value is not None:
            if key not in fields:
                raise ConfigError(f"unknown option {key}")
            setattr(cfg, key, value)
    return cfg.validate()
