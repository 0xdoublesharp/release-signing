"""Align, sign and check an Android app."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from .common import SigningError, decode, load_settings, require, run, say, sha256, take_secrets, write_secret

SECRETS = ("ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_ALIAS")
SETTINGS = {"package": str, "certificateSha256": str}


def build_tools() -> Path:
    """Return the newest installed Android build tools."""
    places = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"), "~/Library/Android/sdk", "~/Android/Sdk"]
    for place in filter(None, places):
        versions = [
            (tuple(int(part) for part in folder.name.split(".")), folder)
            for folder in Path(str(place)).expanduser().glob("build-tools/*")
            if re.fullmatch(r"\d+(\.\d+)*", folder.name) and (folder / "apksigner").exists()
        ]
        # Version 35 added alignment for devices with 16 KB memory pages.
        if versions and max(versions)[0] >= (35,):
            return max(versions)[1]
    raise SigningError("Install Android SDK build tools 35 or newer, and set ANDROID_HOME if they aren't in the usual place.")


def sign(settings_file: Path, *, apk: Path, output: Path, work: Path) -> None:
    settings = load_settings(settings_file, "android", SETTINGS)
    require(settings, "android", "package", "certificateSha256")
    expected = re.sub(r"[:\s]", "", settings["certificateSha256"]).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise SigningError('"android.certificateSha256" is not a SHA-256 fingerprint.')
    if not apk.is_file():
        raise SigningError(f"{apk} does not exist.")
    values = take_secrets(SECRETS)
    tools = build_tools()

    badging = run([tools / "aapt2", "dump", "badging", apk]).stdout
    package = re.search(r"^package: name='([^']+)' versionCode='(\d*)' versionName='([^']*)'", badging, re.M)
    if not package or package[1] != settings["package"]:
        raise SigningError(f'{apk.name} is "{package[1] if package else "unknown"}", not "{settings["package"]}".')
    if re.search(r"^(application-debuggable|testOnly)", badging, re.M):
        raise SigningError(f"{apk.name} is a debug or test build.")

    keystore = write_secret(work / "keystore", decode(SECRETS[0], values[SECRETS[0]]))
    aligned, signed = work / "aligned.apk", work / "signed.apk"
    run([tools / "zipalign", "-P", "16", "-f", "4", apk, aligned])
    password = f"env:{SECRETS[1]}"
    command = [tools / "apksigner", "sign", "--ks", keystore, "--ks-key-alias", values[SECRETS[2]]]
    command += ["--ks-pass", password, "--key-pass", password, "--out", signed, aligned]
    try:
        run(command, env={**os.environ, SECRETS[1]: values[SECRETS[1]]})
    finally:
        keystore.unlink()
    run([tools / "zipalign", "-c", "-P", "16", "4", signed])
    details = run([tools / "apksigner", "verify", "--verbose", "--print-certs", signed]).stdout
    found = set(re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", details))
    if found != {expected}:
        raise SigningError(f"{apk.name} was signed by {', '.join(sorted(found))}, not {expected}. Users could not update.")
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(signed), str(output))
    say(f"Signed {package[1]} {package[3]} ({package[2]})")
    say(f"{sha256(output)}  {output.name}")
