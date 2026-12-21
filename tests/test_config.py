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
        assert config.accounts[0].host == 'imap.example.com'
        assert config.accounts[0].port == 993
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

    def test_mailbox_defaults_to_inbox(self, tmp_path) -> None:
        config = load_config(write_config(tmp_path, MINIMAL))
        assert config.accounts[0].mailbox == 'INBOX'

    def test_imap_mailbox_sets_default(self, tmp_path) -> None:
        content = MINIMAL.replace(
            'host = "imap.example.com"',
            'host = "imap.example.com"\nmailbox = "Claude"',
        )
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].mailbox == 'Claude'

    def test_per_account_mailbox_overrides_default(self, tmp_path) -> None:
        content = MINIMAL.replace(
            'host = "imap.example.com"',
            'host = "imap.example.com"\nmailbox = "Claude"',
        ).replace(
            'email = "you@example.com"',
            'email = "you@example.com"\nmailbox = "Logins/Claude"',
        )
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].mailbox == 'Logins/Claude'

    def test_empty_mailbox_rejected(self, tmp_path) -> None:
        content = MINIMAL.replace(
            'email = "you@example.com"',
            'email = "you@example.com"\nmailbox = ""',
        )
        with pytest.raises(ValueError, match='mailbox'):
            load_config(write_config(tmp_path, content))

    def test_per_account_host_overrides_default(self, tmp_path) -> None:
        content = MINIMAL.replace(
            'email = "you@example.com"',
            'email = "you@example.com"\nhost = "imap.other.example"\nport = 1993',
        )
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].host == 'imap.other.example'
        assert config.accounts[0].port == 1993

    def test_account_host_without_imap_section(self, tmp_path) -> None:
        content = '''
[[accounts]]
email = "you@example.com"
password = "secret"
host = "imap.solo.example"
'''
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].host == 'imap.solo.example'
        assert config.accounts[0].port == 993

    def test_mixed_hosts(self, tmp_path) -> None:
        content = MINIMAL + '''
[[accounts]]
email = "work@example.com"
password = "secret2"
host = "imap.work.example"
'''
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].host == 'imap.example.com'
        assert config.accounts[1].host == 'imap.work.example'

    def test_authserv_suffix_inherited_and_overridden(self, tmp_path) -> None:
        content = MINIMAL + '''
[[accounts]]
email = "work@example.com"
password = "secret2"
host = "imap.work.example"
trusted_authserv_suffix = "mx.work.example"

[security]
trusted_authserv_suffix = "mx.example.com"
'''
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].trusted_authserv_suffix == 'mx.example.com'
        assert config.accounts[1].trusted_authserv_suffix == 'mx.work.example'

    def test_authserv_suffix_only_on_account(self, tmp_path) -> None:
        content = MINIMAL + 'trusted_authserv_suffix = "mx.example.com"\n'
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].trusted_authserv_suffix == 'mx.example.com'
        assert config.security.trusted_authserv_suffix == ''

    def test_empty_authserv_suffix_cannot_disable_check(self, tmp_path) -> None:
        content = MINIMAL + '''trusted_authserv_suffix = ""

[security]
trusted_authserv_suffix = "mx.example.com"
'''
        with pytest.raises(ValueError, match='trusted_authserv_suffix'):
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


class TestPasswordCmd:
    def config_with_cmd(self, tmp_path, cmd):
        content = MINIMAL.replace(
            'password = "secret"', f'password_cmd = "{cmd}"',
        )
        return write_config(tmp_path, content)

    def test_stdout_becomes_password(self, tmp_path) -> None:
        config = load_config(self.config_with_cmd(tmp_path, 'echo from-cmd'))
        assert config.accounts[0].password == 'from-cmd'  # noqa: S105

    def test_trailing_newline_stripped_spaces_kept(self, tmp_path) -> None:
        config = load_config(
            self.config_with_cmd(tmp_path, "printf 'p w %s' x"),
        )
        assert config.accounts[0].password == 'p w x'  # noqa: S105

    def test_nonzero_exit_rejected(self, tmp_path) -> None:
        with pytest.raises(ValueError, match='exited with 1'):
            load_config(self.config_with_cmd(tmp_path, 'false'))

    def test_missing_command_rejected(self, tmp_path) -> None:
        with pytest.raises(ValueError, match='not found'):
            load_config(self.config_with_cmd(tmp_path, '/nonexistent/pwcmd'))

    def test_empty_output_rejected(self, tmp_path) -> None:
        with pytest.raises(ValueError, match='no output'):
            load_config(self.config_with_cmd(tmp_path, 'true'))

    def test_inline_password_wins_over_cmd(self, tmp_path) -> None:
        content = MINIMAL.replace(
            'password = "secret"',
            'password = "inline"\npassword_cmd = "false"',
        )
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].password == 'inline'  # noqa: S105

    def test_cmd_wins_over_env(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv('CML_TEST_PW', 'from-env')
        content = MINIMAL.replace(
            'password = "secret"',
            'password_cmd = "echo from-cmd"\npassword_env = "CML_TEST_PW"',
        )
        config = load_config(write_config(tmp_path, content))
        assert config.accounts[0].password == 'from-cmd'  # noqa: S105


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
