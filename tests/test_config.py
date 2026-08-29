"""Tests for configuration loading and validation."""

from __future__ import annotations

import pytest

from claude_magic_link.config import load_config

MINIMAL = '''
[imap]
host = "imap.example.com"

[[accounts]]
email = "you@example.com"
password = "secret"
'''


def write_config(tmp_path, content, mode=0o600):
    path = tmp_path / 'config.toml'
    path.write_text(content, encoding='utf-8')
    path.chmod(mode)
    return path


class TestLoadConfig:
    def test_minimal_config_with_defaults(self, tmp_path) -> None:
        config = load_config(write_config(tmp_path, MINIMAL))
        assert config.imap_host == 'imap.example.com'
        assert config.imap_port == 993
        assert config.max_age_minutes == 10
        assert config.idle_duration == 30
        assert config.log_level == 'INFO'
        assert len(config.accounts) == 1
        assert config.accounts[0].email == 'you@example.com'
        assert config.accounts[0].password == 'secret'  # noqa: S105
        assert config.accounts[0].browser == 'default'
        assert config.security.trusted_sender_domains == ('mail.anthropic.com',)
        assert config.security.allowed_link_host == 'claude.ai'
        assert config.security.allowed_link_path == '/magic-link'
        assert config.security.trusted_authserv_suffix == ''

    def test_missing_file_raises_value_error(self, tmp_path) -> None:
        with pytest.raises(ValueError, match='Config not found'):
            load_config(tmp_path / 'nope.toml')

    def test_missing_imap_host(self, tmp_path) -> None:
        content = MINIMAL.replace('host = "imap.example.com"', '')
        with pytest.raises(ValueError, match='host'):
            load_config(write_config(tmp_path, content))

    def test_account_without_email(self, tmp_path) -> None:
        content = MINIMAL.replace('email = "you@example.com"', '')
        with pytest.raises(ValueError, match='email'):
            load_config(write_config(tmp_path, content))

    def test_no_accounts(self, tmp_path) -> None:
        content = '[imap]\nhost = "imap.example.com"\n'
        with pytest.raises(ValueError, match='accounts'):
            load_config(write_config(tmp_path, content))

    def test_password_env_resolved(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv('CML_TEST_PW', 'from-env')
        content = MINIMAL.replace(
            'password = "secret"', 'password_env = "CML_TEST_PW"',
        )
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].password == 'from-env'  # noqa: S105

    def test_password_env_missing(self, tmp_path, monkeypatch) -> None:
        monkeypatch.delenv('CML_TEST_PW', raising=False)
        content = MINIMAL.replace(
            'password = "secret"', 'password_env = "CML_TEST_PW"',
        )
        with pytest.raises(ValueError, match='CML_TEST_PW'):
            load_config(write_config(tmp_path, content))

    def test_no_password_source(self, tmp_path) -> None:
        content = MINIMAL.replace('password = "secret"', '')
        with pytest.raises(ValueError, match='password'):
            load_config(write_config(tmp_path, content))


class TestInlinePasswordWarning:
    def test_warns_on_world_readable_config(self, tmp_path, capsys) -> None:
        load_config(write_config(tmp_path, MINIMAL, mode=0o644))
        assert 'chmod 600' in capsys.readouterr().err

    def test_silent_on_private_config(self, tmp_path, capsys) -> None:
        load_config(write_config(tmp_path, MINIMAL, mode=0o600))
        assert capsys.readouterr().err == ''

    def test_silent_without_inline_password(
        self, tmp_path, capsys, monkeypatch,
    ) -> None:
        monkeypatch.setenv('CML_TEST_PW', 'x')
        content = MINIMAL.replace(
            'password = "secret"', 'password_env = "CML_TEST_PW"',
        )
        load_config(write_config(tmp_path, content, mode=0o644))
        assert capsys.readouterr().err == ''
