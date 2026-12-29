"""Commands, secrets and settings shared by the Mac and Android tools."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Pattern, Sequence, TypeVar, Union

Value = TypeVar("Value")
_secrets: set[str] = set()


class SigningError(Exception):
    """A problem the person making the release can fix."""


class CommandError(SigningError):
    """A command that failed, with its output."""

    def __init__(self, name: str, status: int, output: str) -> None:
        super().__init__(f"{name} failed with status {status}.\n{output}".strip())
        self.output = output


def say(message: str) -> None:
    print(message, flush=True)


def annotate(kind: str, message: str) -> None:
    """Report a warning or an error, as an annotation in GitHub Actions."""
    message = _redact(message)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        message = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{kind}::{message}", flush=True)
    else:
        print(f"{kind}: {message}", file=sys.stderr, flush=True)


def _redact(text: str) -> str:
    for secret in _secrets:
        text = text.replace(secret, "***")
    return text


def run(
    command: Sequence[Union[str, Path]],
    *,
    env: Optional[Mapping[str, str]] = None,
    timeout: float = 900,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a command and return its output. Error messages leave out its arguments."""
    arguments = [str(part) for part in command]
    words = [Path(arguments[0]).name]
    for word in arguments[1:3]:
        if not re.fullmatch(r"[a-z][a-z-]*", word):
            break
        words.append(word)
    name = " ".join(words)
    try:
        result = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            env=env,
            timeout=timeout,
        )
    except FileNotFoundError as error:
        raise SigningError(f"{arguments[0]} is not installed.") from error
    except subprocess.TimeoutExpired as error:
        raise SigningError(f"{name} did not finish within {timeout:.0f} seconds.") from error
    if check and result.returncode:
        output = _redact(result.stdout + result.stderr).strip()
        raise CommandError(name, result.returncode, output)
    return result


def retry(
    action: Callable[[], Value],
    *,
    attempts: int = 5,
    delay: float = 2,
    only: Optional[Pattern[str]] = None,
) -> Value:
    """Repeat an action that can fail for a reason that passes, such as a busy disk image."""
    for attempt in range(attempts):
        try:
            return action()
        except CommandError as error:
            if attempt == attempts - 1 or (only and not only.search(error.output)):
                raise
            time.sleep(delay * 2**attempt)
    raise AssertionError("retry needs at least one attempt")


def take_secrets(names: Sequence[str]) -> dict[str, str]:
    """Read secrets from the environment and remove them from it.

    Later commands inherit the environment, so none of them can see these values.
    """
    values = {name: os.environ.pop(name, "").strip() for name in names}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise SigningError(f"These secrets are missing: {', '.join(missing)}. See docs/setup.md.")
    # A key's alias isn't secret, and hiding a word like "release" would garble messages.
    _secrets.update(value for name, value in values.items() if not name.endswith("_ALIAS"))
    return values


def decode(name: str, value: str) -> bytes:
    try:
        return base64.b64decode("".join(value.split()), validate=True)
    except binascii.Error as error:
        raise SigningError(f"{name} is not valid base64.") from error


def write_secret(path: Path, data: bytes) -> Path:
    """Create a new owner-only file and write secret bytes to it."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)
    return path


def load_settings(path: Path, section: str, keys: Mapping[str, type]) -> dict[str, Any]:
    """Return one section of the settings file. Unknown keys are errors, so typos surface."""
    try:
        document = json.loads(path.read_text("utf-8"))
    except FileNotFoundError as error:
        raise SigningError(f"{path} does not exist.") from error
    except ValueError as error:
        raise SigningError(f"{path} is not valid JSON: {error}") from error
    if not isinstance(document, dict) or not set(document) <= {"macos", "android"}:
        raise SigningError(f'{path} can only contain "macos" and "android".')
    settings = document.get(section)
    if not isinstance(settings, dict):
        raise SigningError(f'{path} has no "{section}" section.')
    for key, value in settings.items():
        if key not in keys:
            raise SigningError(f'{path} has an unknown setting "{section}.{key}".')
        if not isinstance(value, keys[key]) or not value:
            raise SigningError(f'"{section}.{key}" in {path} has the wrong type or is empty.')
    return settings


def require(settings: Mapping[str, Any], section: str, *keys: str) -> None:
    for key in keys:
        if key not in settings:
            raise SigningError(f'Add "{section}.{key}" to the settings file.')


def match(patterns: Mapping[str, Value], names: Iterable[str], setting: str) -> dict[str, Value]:
    """Give each name the value of the pattern it matches. In a pattern, * also matches /."""
    names = list(names)
    matched: dict[str, Value] = {}
    for pattern, value in patterns.items():
        hits = [name for name in names if fnmatch.fnmatchcase(name, pattern)]
        if not hits:
            raise SigningError(f'"{pattern}" in "{setting}" does not match anything in this app.')
        for name in hits:
            if matched.setdefault(name, value) != value:
                raise SigningError(f'Two patterns in "{setting}" match {name}.')
    return matched


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()
