"""Configuration loading from TOML and environment variables."""

from __future__ import annotations

import os
import platform
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class AccountConfig:
    email: str
    password: str
    browser: str = 'default'


@dataclass
class SecurityConfig:
    trusted_sender_domains: tuple[str, ...] = ('mail.anthropic.com',)
    allowed_link_host: str = 'claude.ai'
    allowed_link_path: str = '/magic-link'
    trusted_authserv_suffix: str = ''


@dataclass
class Config:
    imap_host: str
    imap_port: int
    accounts: list[AccountConfig]
    security: SecurityConfig = field(default_factory=SecurityConfig)
    max_age_minutes: int = 10
    idle_duration: int = 30
    log_level: str = 'INFO'


def default_config_path() -> Path:
    if platform.system() == 'Darwin':
        return (
            Path.home() / 'Library' / 'Application Support'
            / 'claude-magic-link' / 'config.toml'
        )
    config_home = os.environ.get('XDG_CONFIG_HOME', '')
    base = Path(config_home) if config_home else Path.home() / '.config'
    return base / 'claude-magic-link' / 'config.toml'


def _warn_if_inline_password_exposed(config_path: Path, raw: dict) -> None:
    if not any('password' in acc for acc in raw.get('accounts', [])):
        return
    mode = config_path.stat().st_mode & 0o777
    if mode & 0o077:
        print(
            f"Warning: {config_path} contains an inline password but is "
            f"readable by other users (mode {mode:o}). "
            f"Run: chmod 600 {config_path}",
            file=sys.stderr,
        )


def _resolve_password(account: dict) -> str:
    if 'password' in account:
        pw = str(account['password'])
        if not pw:
            raise ValueError(
                f"Account {account.get('email', '?')}: 'password' must not be empty"
            )
        return pw
    env_var = account.get('password_env', '')
    if not env_var:
        raise ValueError(
            f"Account {account.get('email', '?')}: "
            f"either 'password' or 'password_env' is required"
        )
    value = os.environ.get(env_var)
    if not value:
        raise ValueError(
            f"Account {account.get('email', '?')}: "
            f"environment variable '{env_var}' is not set or empty"
        )
    return value


def load_config(path: Path | None = None) -> Config:
    config_path = path or default_config_path()
    if not config_path.is_file():
        raise ValueError(
            f"Config not found: {config_path}\n"
            f"Copy config.example.toml there and edit it.\n"
            f"See: https://github.com/fidpa/claude-magic-link#configuration"
        )

    raw = tomllib.loads(config_path.read_text(encoding='utf-8'))
    _warn_if_inline_password_exposed(config_path, raw)

    imap = raw.get('imap', {})
    if 'host' not in imap:
        raise ValueError("Config: [imap] host is required")

    accounts = []
    for acc in raw.get('accounts', []):
        if 'email' not in acc:
            raise ValueError("Config: each [[accounts]] entry needs 'email'")
        accounts.append(AccountConfig(
            email=acc['email'],
            password=_resolve_password(acc),
            browser=acc.get('browser', 'default'),
        ))
    if not accounts:
        raise ValueError("Config: at least one [[accounts]] entry is required")

    sec_raw = raw.get('security', {})
    security = SecurityConfig(
        trusted_sender_domains=tuple(
            sec_raw.get('trusted_sender_domains', ['mail.anthropic.com'])
        ),
        allowed_link_host=sec_raw.get('allowed_link_host', 'claude.ai'),
        allowed_link_path=sec_raw.get('allowed_link_path', '/magic-link'),
        trusted_authserv_suffix=sec_raw.get('trusted_authserv_suffix', ''),
    )

    general = raw.get('general', {})
    return Config(
        imap_host=imap['host'],
        imap_port=imap.get('port', 993),
        accounts=accounts,
        security=security,
        max_age_minutes=general.get('max_age_minutes', 10),
        idle_duration=general.get('idle_duration', 30),
        log_level=general.get('log_level', 'INFO'),
    )
