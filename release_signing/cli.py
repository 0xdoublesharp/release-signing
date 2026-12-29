"""The release-signing command."""

from __future__ import annotations

import argparse
import shutil
import signal
import sys
import tempfile
from pathlib import Path
from typing import NoReturn, Optional, Sequence

from . import android, macos
from .common import SigningError, annotate

STILL_WAITING = 75


def file_name(value: str) -> str:
    if value != Path(value).name:
        raise argparse.ArgumentTypeError("give a file name without a folder")
    return value


def parser() -> argparse.ArgumentParser:
    main = argparse.ArgumentParser(prog="release-signing", description="Sign Mac and Android releases.")
    commands = main.add_subparsers(dest="command", required=True, metavar="COMMAND")
    mac = commands.add_parser("macos", help="sign, notarize, staple and check a Mac release")
    resume = commands.add_parser("macos-resume", help="finish a release that Apple was still checking")
    commands.add_parser("macos-check", help="confirm the Apple certificate and API key work")
    apk = commands.add_parser("android", help="align, sign and check an Android app")

    mac.add_argument("--app", type=Path, help="the unsigned app, or the .dmg, .zip or .pkg that contains it")
    mac.add_argument("--dmg", type=file_name, help="file name for the signed disk image")
    mac.add_argument("--zip", type=file_name, help="file name for a signed ZIP, if you also want one")
    mac.add_argument("--cli", type=Path, action="append", default=[], help="a .tar.gz of command-line tools (repeatable)")
    mac.add_argument("--trial", action="store_true", help="use a throwaway certificate and skip Apple; don't publish the result")
    for command in (mac, resume):
        command.add_argument("--output", type=Path, default=Path("signed"), help="folder for the signed files (default: signed)")
        command.add_argument(
            "--timeout", type=float, default=60, metavar="MINUTES", help="how long to wait for Apple (default: 60)"
        )
    apk.add_argument("--apk", type=Path, required=True, help="the unsigned release APK")
    apk.add_argument("--output", type=Path, required=True, help="the signed APK to write")
    for command in (mac, resume, apk):
        settings = Path("release-signing.json")
        command.add_argument("--settings", type=Path, default=settings, help=f"signing settings for this app (default: {settings})")
    return main


def run(options: argparse.Namespace, work: Path) -> None:
    if options.command == "android":
        android.sign(options.settings, apk=options.apk, output=options.output, work=work)
        return
    if sys.platform != "darwin":
        raise SigningError("Mac apps can only be signed on a Mac.")
    if options.command == "macos":
        macos.sign(
            options.settings,
            app=options.app,
            dmg=options.dmg,
            zip=options.zip,
            archives=options.cli,
            output=options.output,
            minutes=options.timeout,
            trial=options.trial,
            work=work,
        )
    elif options.command == "macos-resume":
        macos.resume(options.settings, output=options.output, minutes=options.timeout, work=work)
    else:
        macos.check_credentials(work)


def stop(number: int, _: object) -> NoReturn:
    raise SystemExit(128 + number)


def main(arguments: Optional[Sequence[str]] = None) -> int:
    commands = parser()
    options = commands.parse_args(arguments)
    if options.command == "macos":
        if not options.app and not options.cli:
            commands.error("macos needs --app, --cli or both")
        if bool(options.app) != bool(options.dmg) or (options.zip and not options.app):
            commands.error("--app and --dmg go together, and --zip needs both")
    # A cancelled job gets SIGTERM. Exiting normally still deletes the keychain and key files.
    signal.signal(signal.SIGTERM, stop)
    work = Path(tempfile.mkdtemp(prefix="release-signing-")).resolve()
    try:
        run(options, work)
    except macos.StillWaiting as error:
        annotate("error", str(error))
        return STILL_WAITING
    except SigningError as error:
        annotate("error", str(error))
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0
