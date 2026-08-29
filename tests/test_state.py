"""Tests for deduplication state persistence."""

from __future__ import annotations

import pytest

from claude_magic_link import state
from claude_magic_link.state import STATE_KEEP, load_state, save_state


@pytest.fixture(autouse=True)
def isolated_state_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(state, 'default_state_dir', lambda: tmp_path)
    return tmp_path


class TestStateRoundTrip:
    def test_save_and_load(self) -> None:
        save_state(['<a@x>', '<b@x>'])
        assert load_state() == ['<a@x>', '<b@x>']

    def test_missing_file_returns_empty(self) -> None:
        assert load_state() == []

    def test_corrupt_file_returns_empty(self, isolated_state_dir) -> None:
        state.state_file().write_text('not json{', encoding='utf-8')
        assert load_state() == []

    def test_save_trims_to_state_keep(self) -> None:
        entries = [f'<{i}@x>' for i in range(STATE_KEEP + 50)]
        save_state(entries)
        loaded = load_state()
        assert len(loaded) == STATE_KEEP
        assert loaded == entries[-STATE_KEEP:]

    def test_overwrite_is_atomic_replacement(self) -> None:
        save_state(['<old@x>'])
        save_state(['<new@x>'])
        assert load_state() == ['<new@x>']
        assert not state.state_file().with_suffix('.tmp').exists()
