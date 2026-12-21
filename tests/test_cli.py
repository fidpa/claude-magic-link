"""Tests for the per-account authserv-id in handler and provider check."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from claude_magic_link import cli
from claude_magic_link.config import AccountConfig, Config, SecurityConfig
from claude_magic_link.imap import MailCandidate

ANTHROPIC = 'mail.anthropic.com'
HOME = 'you@example.com'
WORK = 'you@work.example'


def make_config(work_suffix: str = 'mx.work.example') -> Config:
    return Config(
        accounts=[
            AccountConfig(
                email=HOME, password='x',  # noqa: S106
                trusted_authserv_suffix='mx.example.com',
            ),
            AccountConfig(
                email=WORK, password='x',  # noqa: S106
                trusted_authserv_suffix=work_suffix,
            ),
        ],
        security=SecurityConfig(trusted_authserv_suffix='mx.example.com'),
    )


def candidate(to_addr: str, authserv_id: str, suffix: str) -> MailCandidate:
    encoded = base64.b64encode(to_addr.encode()).decode()
    return MailCandidate(
        message_id='<id@host>',
        sender=f'login@{ANTHROPIC}',
        to_addr=to_addr,
        url=f'https://claude.ai/magic-link#token:{encoded}',
        age_seconds=5,
        auth_results=[f'{authserv_id}; dkim=pass header.d={ANTHROPIC}'],
        authserv_suffix=suffix,
    )


@pytest.fixture
def handler(monkeypatch: pytest.MonkeyPatch) -> cli.LinkHandler:
    monkeypatch.setattr(cli, 'load_state', lambda: [])
    return cli.LinkHandler(make_config(), dry_run=True)


class TestPerAccountSuffix:
    def test_each_account_uses_its_own_suffix(
        self, handler: cli.LinkHandler,
    ) -> None:
        for addr, suffix in ((HOME, 'mx.example.com'), (WORK, 'mx.work.example')):
            assert handler._reject_reason(candidate(addr, suffix, suffix)) is None

    def test_suffix_of_other_account_rejected(
        self, handler: cli.LinkHandler,
    ) -> None:
        cand = candidate(WORK, 'mx.example.com', 'mx.work.example')
        reason = handler._reject_reason(cand)
        assert reason is not None
        assert 'DKIM' in reason


class TestWarnUnverifiedAccounts:
    def test_names_only_the_unprotected_account(
        self, caplog: pytest.LogCaptureFixture,
    ) -> None:
        cli.warn_unverified_accounts(make_config(work_suffix=''))
        assert WORK in caplog.text
        assert HOME not in caplog.text

    def test_silent_when_all_or_none_verify(
        self, caplog: pytest.LogCaptureFixture,
    ) -> None:
        cli.warn_unverified_accounts(make_config())
        cli.warn_unverified_accounts(
            Config(accounts=[AccountConfig(email=HOME, password='x')]),  # noqa: S106
        )
        assert caplog.text == ''


class TestMain:
    def test_startup_warns_about_unverified_account(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setattr('sys.argv', ['claude-magic-link', '--check-provider'])
        monkeypatch.setattr(
            cli, 'load_config', lambda _path: make_config(work_suffix=''),
        )
        monkeypatch.setattr(cli, 'setup_logging', lambda _level: None)
        monkeypatch.setattr(cli, 'run_check_provider', lambda _config: 0)
        assert cli.main() == 0
        assert WORK in caplog.text

    @pytest.mark.parametrize(('option', 'code'), [
        ('--check-provider', 2), ('--once', 1),
    ])
    def test_configuration_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
        option: str, code: int,
    ) -> None:
        missing = str(tmp_path / 'nope.toml')
        monkeypatch.setattr(
            'sys.argv', ['claude-magic-link', '--config', missing, option],
        )
        assert cli.main() == code


class TestRunCheckProvider:
    def test_account_without_suffix_is_not_reported_safe(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(
            cli, 'check_provider_probe', lambda _acc, _cfg: ('safe', 'ok'),
        )
        assert cli.run_check_provider(make_config(work_suffix='')) == 2
        out = capsys.readouterr().out
        assert f'{HOME}: OK' in out
        assert f'{WORK}: NOT CHECKED' in out

    @pytest.mark.parametrize('other', ['no-probe', 'error', 'no-suffix'])
    def test_unsafe_takes_precedence(
        self, monkeypatch: pytest.MonkeyPatch, other: str,
    ) -> None:
        def probe(account: AccountConfig, _config: Config) -> tuple[str, str]:
            if account.email == HOME:
                return 'unsafe', 'forged pass survived'
            if other == 'error':
                raise OSError('connection lost')
            return other, 'nothing found'

        monkeypatch.setattr(cli, 'check_provider_probe', probe)
        suffix = '' if other == 'no-suffix' else 'mx.work.example'
        assert cli.run_check_provider(make_config(work_suffix=suffix)) == 1

    def test_all_safe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            cli, 'check_provider_probe', lambda _acc, _cfg: ('safe', 'ok'),
        )
        assert cli.run_check_provider(make_config()) == 0

    def test_no_suffix_at_all(self) -> None:
        config = Config(accounts=[AccountConfig(email=HOME, password='x')])  # noqa: S106
        assert cli.run_check_provider(config) == 2
