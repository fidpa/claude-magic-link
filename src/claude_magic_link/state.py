"""Deduplication state for processed magic links."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import platform
from pathlib import Path

logger = logging.getLogger('claude-magic-link')

STATE_KEEP = 200


def default_state_dir() -> Path:
    if platform.system() == 'Darwin':
        return (
            Path.home() / 'Library' / 'Application Support'
            / 'claude-magic-link' / 'state'
        )
    data_home = os.environ.get('XDG_DATA_HOME', '')
    base = Path(data_home) if data_home else Path.home() / '.local' / 'share'
    return base / 'claude-magic-link' / 'state'


def state_file() -> Path:
    return default_state_dir() / 'seen.json'


def load_state() -> list[str]:
    try:
        return json.loads(state_file().read_text(encoding='utf-8'))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.warning(f"State file unreadable ({exc}), starting fresh")
        return []


def save_state(seen: list[str]) -> None:
    path = state_file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    try:
        tmp.write_text(json.dumps(seen[-STATE_KEEP:]), encoding='utf-8')
        tmp.replace(path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
