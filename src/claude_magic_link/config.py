"""Configuration loading from TOML.

Resolves each account's password from one of three sources: an inline
value, the stdout of a command (password_cmd), or an environment variable.
"""

from __future__ import annotations

import os
import platform
import shlex
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

PASSWORD_CMD_TIMEOUT = 60


@dataclass
class AccountConfig:
    email: str
    password: str
    browser: str = 'default'
    host: str = ''
    port: int = 993
    mailbox: str = 'INBOX'
    trusted_authserv_suffix: str = ''


@dataclass
class SecurityConfig:
    trusted_sender_domains: tuple[str, ...] = ('mail.anthropic.com',)
    allowed_link_host: str = 'claude.ai'
    allowed_link_path: str = '/magic-link'
    trusted_authserv_suffix: str = ''


@dataclass
class Config:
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


def _run_password_cmd(cmd: str, email: str) -> str:
    try:
        result = subprocess.run(  # noqa: S603
            shlex.split(cmd),
            capture_output=True,
            text=True,
            check=False,
            timeout=PASSWORD_CMD_TIMEOUT,
        )
    except FileNotFoundError:
        raise ValueError(
            f"Account {email}: password_cmd not found: {cmd!r}"
        ) from None
    except subprocess.TimeoutExpired:
        raise ValueError(
            f"Account {email}: password_cmd timed out "
            f"after {PASSWORD_CMD_TIMEOUT}s"
        ) from None
    if result.returncode != 0:
        stderr = result.stderr.strip()
        raise ValueError(
            f"Account {email}: password_cmd exited with {result.returncode}"
            + (f": {stderr}" if stderr else '')
        )
    password = result.stdout.rstrip('\r\n')
    if not password:
        raise ValueError(f"Account {email}: password_cmd produced no output")
    return password


def _resolve_password(account: dict) -> str:
    email = account.get('email', '?')
    if 'password' in account:
        pw = str(account['password'])
        if not pw:
            raise ValueError(f"Account {email}: 'password' must not be empty")
        return pw
    if 'password_cmd' in account:
        cmd = str(account['password_cmd'])
        if not cmd:
            raise ValueError(
                f"Account {email}: 'password_cmd' must not be empty"
            )
        return _run_password_cmd(cmd, email)
    env_var = account.get('password_env', '')
    if not env_var:
        raise ValueError(
            f"Account {email}: one of 'password', 'password_cmd', or "
            f"'password_env' is required"
        )
    value = os.environ.get(env_var)
    if not value:
        raise ValueError(
            f"Account {email}: environment variable '{env_var}' "
            f"is not set or empty"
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
    default_host = imap.get('host', '')
    default_port = imap.get('port', 993)
    default_mailbox = imap.get('mailbox', 'INBOX')

    sec_raw = raw.get('security', {})
    default_suffix = sec_raw.get('trusted_authserv_suffix', '')

    accounts = []
    for acc in raw.get('accounts', []):
        if 'email' not in acc:
            raise ValueError("Config: each [[accounts]] entry needs 'email'")
        host = acc.get('host', default_host)
        if not host:
            raise ValueError(
                f"Account {acc['email']}: no IMAP host; set [imap] host "
                f"or a per-account 'host'"
            )
        mailbox = acc.get('mailbox', default_mailbox)
        if not mailbox:
            raise ValueError(
                f"Account {acc['email']}: 'mailbox' must not be empty"
            )
        suffix = acc.get('trusted_authserv_suffix', default_suffix)
        if default_suffix and not suffix:
            raise ValueError(
                f"Account {acc['email']}: 'trusted_authserv_suffix' must not "
                f"be empty while [security] sets one"
            )
        accounts.append(AccountConfig(
            email=acc['email'],
            password=_resolve_password(acc),
            browser=acc.get('browser', 'default'),
            host=host,
            port=acc.get('port', default_port),
            mailbox=mailbox,
            trusted_authserv_suffix=suffix,
        ))
    if not accounts:
        raise ValueError("Config: at least one [[accounts]] entry is required")

    security = SecurityConfig(
        trusted_sender_domains=tuple(
            sec_raw.get('trusted_sender_domains', ['mail.anthropic.com'])
        ),
        allowed_link_host=sec_raw.get('allowed_link_host', 'claude.ai'),
        allowed_link_path=sec_raw.get('allowed_link_path', '/magic-link'),
        trusted_authserv_suffix=default_suffix,
    )

    general = raw.get('general', {})
    return Config(
        accounts=accounts,
        security=security,
        max_age_minutes=general.get('max_age_minutes', 10),
        idle_duration=general.get('idle_duration', 30),
        log_level=general.get('log_level', 'INFO'),
    )
