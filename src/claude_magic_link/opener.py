"""Platform-aware browser opening and desktop notifications."""

from __future__ import annotations

import contextlib
import json
import logging
import platform
import subprocess

logger = logging.getLogger('claude-magic-link')

SUBPROCESS_TIMEOUT = 30
_SYSTEM = platform.system()


def open_in_browser(browser: str, url: str) -> bool:
    try:
        if browser == 'default':
            cmd = _default_open_cmd(url)
        elif _SYSTEM == 'Darwin' and '.' in browser:
            cmd = ['open', '-b', browser, url]
        else:
            cmd = [browser, url]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT,
        )
    except FileNotFoundError:
        logger.error(f"Browser command not found: {browser}")
        return False
    except subprocess.TimeoutExpired:
        logger.error(f"Browser {browser} did not respond within {SUBPROCESS_TIMEOUT}s")
        return False
    except OSError as exc:
        logger.error(f"Failed to launch browser {browser}: {exc}")
        return False

    if result.returncode != 0:
        logger.error(
            f"Browser {browser} exited with {result.returncode}: "
            f"{result.stderr.strip()}"
        )
        return False
    return True


def _default_open_cmd(url: str) -> list[str]:
    if _SYSTEM == 'Darwin':
        return ['open', url]
    return ['xdg-open', url]


def notify(title: str, text: str) -> None:
    with contextlib.suppress(OSError, subprocess.SubprocessError, FileNotFoundError):
        if _SYSTEM == 'Darwin':
            # ensure_ascii=False: AppleScript has no \uXXXX escapes
            script = (
                f'display notification {json.dumps(text, ensure_ascii=False)} '
                f'with title {json.dumps(title, ensure_ascii=False)}'
            )
            subprocess.run(
                ['osascript', '-e', script],
                check=False,
                timeout=SUBPROCESS_TIMEOUT,
            )
        else:
            subprocess.run(
                ['notify-send', title, text],
                check=False,
                timeout=SUBPROCESS_TIMEOUT,
            )
