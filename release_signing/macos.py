"""Sign, notarize, staple and check a Mac app and its command-line tools."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import itertools
import json
import os
import plistlib
import re
import secrets
import shutil
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Mapping, Optional, Sequence

from .common import (
    CommandError,
    SigningError,
    annotate,
    decode,
    load_settings,
    match,
    require,
    retry,
    run,
    say,
    sha256,
    take_secrets,
    write_secret,
)

CERTIFICATE_SECRETS = ("APPLE_SIGNING_CERTIFICATE_P12_BASE64", "APPLE_SIGNING_CERTIFICATE_PASSWORD")
NOTARY_SECRETS = ("APPLE_API_PRIVATE_KEY_BASE64", "APPLE_API_KEY_ID", "APPLE_API_ISSUER")
SETTINGS = {"teamId": str, "bundleId": str, "entitlements": dict, "identifiers": dict, "cli": dict}
APPLE_CERTIFICATE = Path(__file__).with_name("DeveloperIDG2CA.cer")
# LibreSSL reads the certificate files Keychain Access exports. OpenSSL 3 needs extra flags.
OPENSSL = "/usr/bin/openssl"
UNFINISHED = "unfinished"
COMPRESSED = ("-format", "UDZO", "-imagekey", "zlib-level=6")

EXECUTABLE = 2
SIGNABLE = {EXECUTABLE, 6, 8}  # Programs, dynamic libraries and loadable bundles.


class StillWaiting(SigningError):
    """Apple has not finished checking a submission."""


@dataclass(frozen=True)
class Settings:
    team: str
    bundle: str
    entitlements: Mapping[str, Path]
    identifiers: Mapping[str, str]
    tools: Mapping[str, str]

    @classmethod
    def load(cls, path: Path) -> Settings:
        values = load_settings(path, "macos", SETTINGS)
        require(values, "macos", "teamId")
        entitlements = {name: path.parent / file for name, file in values.get("entitlements", {}).items()}
        for file in entitlements.values():
            if read_plist(file).get("com.apple.security.get-task-allow"):
                raise SigningError(f"Remove get-task-allow from {file}. Apple rejects apps that have it.")
        return cls(
            team=values["teamId"],
            bundle=values.get("bundleId", ""),
            entitlements=entitlements,
            identifiers=values.get("identifiers", {}),
            tools=values.get("cli", {}),
        )


@dataclass(frozen=True)
class Code:
    """Something codesign signs on its own: a file, or a bundle's folder."""

    name: str  # The path inside the app. The app itself is ".".
    path: Path
    program: bool  # Runs as its own process, so it can have entitlements.


@dataclass
class Release:
    """The signed files of one release, before Apple has checked them."""

    folder: Path
    dmg: Optional[str] = None
    zip: Optional[str] = None
    archives: list[str] = field(default_factory=list)
    submissions: dict[str, str] = field(default_factory=dict)

    def save(self) -> None:
        state = {name: value for name, value in vars(self).items() if name != "folder"}
        (self.folder / "state.json").write_text(json.dumps(state, indent=2) + "\n")

    @classmethod
    def load(cls, folder: Path) -> Release:
        try:
            return cls(folder=folder, **json.loads((folder / "state.json").read_text()))
        except FileNotFoundError as error:
            raise SigningError(f"There is no unfinished release in {folder}.") from error


# Reading an app


def read_plist(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as file:
            value = plistlib.load(file)
    except FileNotFoundError as error:
        raise SigningError(f"{path} does not exist.") from error
    except (ValueError, plistlib.InvalidFileException) as error:
        raise SigningError(f"{path} is not a valid property list.") from error
    if not isinstance(value, dict):
        raise SigningError(f"{path} is not a dictionary.")
    return value


def macho_type(path: Path) -> Optional[int]:
    """Return the Mach-O file type, or None for any other file."""
    with path.open("rb") as file:
        header = file.read(16)
        magic = header[:4].hex()
        if magic in ("cafebabe", "cafebabf"):
            # Java class files start the same way, but with a version of 45 or more here.
            if not 0 < int.from_bytes(header[4:8], "big") < 45:
                return None
            start, size = (16, 8) if magic == "cafebabf" else (16, 4)
            file.seek(start)
            file.seek(int.from_bytes(file.read(size), "big"))
            header = file.read(16)
            magic = header[:4].hex()
    if magic in ("cffaedfe", "cefaedfe"):
        return int.from_bytes(header[12:16], "little")
    if magic in ("feedface", "feedfacf"):
        return int.from_bytes(header[12:16], "big")
    return None


def main_executable(folder: Path) -> Optional[Path]:
    """Return a bundle's main file, or None if codesign would not treat the folder as code."""
    if (folder / "Contents" / "Info.plist").is_file():
        info, files, name = folder / "Contents" / "Info.plist", folder / "Contents" / "MacOS", folder.stem
    elif folder.parent.name == "Versions" and folder.parent.parent.suffix == ".framework":
        info, files, name = folder / "Resources" / "Info.plist", folder, folder.parent.parent.stem
    elif folder.suffix == ".framework" and not (folder / "Versions").exists():
        info, files, name = folder / "Info.plist", folder, folder.stem
    else:
        return None
    if info.is_file():
        name = read_plist(info).get("CFBundleExecutable") or name
    return files / name if (files / name).is_file() else None


def find_code(app: Path) -> list[Code]:
    """List everything to sign, deepest first, so each signature covers finished contents."""
    kinds: dict[Path, int] = {}
    mains: set[Path] = set()
    for directory, _, names in os.walk(app):
        folder = Path(directory)
        main = main_executable(folder)
        if main:
            mains.add(main)
            kinds[folder] = macho_type(main) or EXECUTABLE
        for path in (folder / name for name in names):
            kind = None if path.is_symlink() else macho_type(path)
            if kind in SIGNABLE:
                kinds[path] = kind
    if app not in kinds:
        raise SigningError(f"{app.name} has no main executable.")
    code = [
        Code(name=path.relative_to(app).as_posix(), path=path, program=kind == EXECUTABLE)
        for path, kind in kinds.items()
        if path not in mains
    ]
    return sorted(code, key=lambda item: (-len(item.path.parts), item.name))


def find_app(folder: Path) -> Path:
    """Return the only app in a folder. Apps inside that app don't count."""
    apps = []
    for directory, names, _ in os.walk(folder):
        found = [name for name in names if name.endswith(".app") and not Path(directory, name).is_symlink()]
        apps += [Path(directory, name) for name in found]
        names[:] = [name for name in names if name not in found]
    if len(apps) != 1:
        raise SigningError(f"Expected one app but found {len(apps)}.")
    return apps[0]


def copy_app(source: Path, destination: Path) -> Path:
    """Copy an app without the file attributes that codesign rejects."""
    run(["ditto", "--norsrc", "--noextattr", "--noqtn", "--noacl", source, destination])
    return destination


@contextlib.contextmanager
def mounted(image: Path, folder: Path, *, writable: bool = False) -> Iterator[Path]:
    folder.mkdir()
    mode = "-readwrite" if writable else "-readonly"
    attach = ["hdiutil", "attach", image, "-mountpoint", folder, mode, "-nobrowse", "-noautoopen"]
    retry(lambda: run(attach))
    try:
        yield folder
    finally:
        try:
            retry(lambda: run(["hdiutil", "detach", folder]), attempts=4)
        except CommandError:
            run(["hdiutil", "detach", folder, "-force"])
        folder.rmdir()


def extract_app(source: Path, work: Path) -> Path:
    """Copy the app out of a .app, .dmg, .zip or .pkg."""
    folder = work / "app"
    folder.mkdir()
    kind = source.suffix.lower()
    if kind == ".app" and source.is_dir():
        return copy_app(source, folder / source.name)
    if not source.is_file():
        raise SigningError(f"{source} does not exist.")
    if kind == ".dmg":
        with mounted(source, work / "source") as volume:
            app = find_app(volume)
            return copy_app(app, folder / app.name)
    unpacked = work / "unpacked"
    if kind == ".zip":
        run(["ditto", "-x", "-k", source, unpacked])
    elif kind == ".pkg":
        run(["pkgutil", "--expand-full", source, unpacked])
    else:
        raise SigningError(f"{source.name} is not a .app, .dmg, .zip or .pkg.")
    app = find_app(unpacked)
    return copy_app(app, folder / app.name)


# Signing


@dataclass(frozen=True)
class Signer:
    identity: str
    team: str
    keychain: Path
    home: Path
    trial: bool

    def sign(self, path: Path, *options: str, runtime: bool = True) -> None:
        command: list[Any] = ["codesign", "--force", "--sign", self.identity, "--keychain", self.keychain]
        command.append("--timestamp=none" if self.trial else "--timestamp")
        if runtime:
            command += ["--options", "runtime"]
        environment = {**os.environ, "HOME": str(self.home)}
        # Apple's timestamp server sometimes drops a request when an app has many files.
        retry(
            lambda: run([*command, *options, path], env=environment, timeout=300),
            only=re.compile("timestamp", re.IGNORECASE),
        )


@contextlib.contextmanager
def signing_keychain(certificate: bytes, password: str, team: Optional[str], *, trial: bool, work: Path) -> Iterator[Signer]:
    """Import the certificate into a temporary keychain that no other program uses.

    A private home folder gives these commands their own keychain list, so the
    login keychain and its settings stay untouched, even if this process is killed.
    """
    home = work / "home"
    for name in ("Preferences", "Keychains"):
        (home / "Library" / name).mkdir(parents=True)
    keychain = work / "signing.keychain-db"
    bundle = write_secret(work / "certificate.p12", certificate)
    passphrase = secrets.token_hex(24)
    environment = {**os.environ, "HOME": str(home)}

    def security(*arguments: Any) -> str:
        return run(["security", *arguments], env=environment, timeout=120).stdout

    try:
        security("create-keychain", "-p", passphrase, keychain)
        security("set-keychain-settings", keychain)  # Without this it locks after five minutes.
        security("unlock-keychain", "-p", passphrase, keychain)
        security("import", APPLE_CERTIFICATE, "-k", keychain)
        try:
            security("import", bundle, "-k", keychain, "-f", "pkcs12", "-P", password, "-T", "/usr/bin/codesign")
        except CommandError as error:
            raise SigningError("The signing certificate did not open. Check its password.") from error
        security("set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", passphrase, keychain)
        security("list-keychains", "-d", "user", "-s", keychain)
        identities = re.findall(r"^\s*\d+\) ([0-9A-F]{40}) ", security("find-identity", "-p", "codesigning", keychain), re.M)
        if len(set(identities)) != 1:
            raise SigningError(f"Expected one signing certificate with its private key but found {len(set(identities))}.")
        if not trial:
            team = check_certificate(security("find-certificate", "-a", "-Z", "-p", keychain), identities[0], team, work)
        yield Signer(identities[0], team or "", keychain, home, trial)
    finally:
        bundle.unlink()
        if keychain.exists():
            security("delete-keychain", keychain)


def check_certificate(listing: str, identity: str, team: Optional[str], work: Path) -> str:
    """Confirm the certificate is a current Developer ID and return its team."""
    entry = next(entry for entry in re.split(r"^SHA-256 hash: ", listing, flags=re.M) if f"SHA-1 hash: {identity}" in entry)
    file = work / "certificate.pem"
    file.write_text(entry[entry.index("-----BEGIN") :])
    details = run([OPENSSL, "x509", "-in", file, "-noout", "-subject", "-enddate"]).stdout
    subject = re.search(r"CN ?= ?(Developer ID Application: .+? \((\w+)\))", details)
    end = re.search(r"notAfter=(.+)", details)
    if not subject or not end or (team and subject[2] != team):
        raise SigningError(f"This is not a Developer ID Application certificate{f' for team {team}' if team else ''}.")
    expires = datetime.strptime(end[1].strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    if expires < datetime.now(timezone.utc):
        raise SigningError(f"The signing certificate expired on {expires:%Y-%m-%d}.")
    if expires < datetime.now(timezone.utc) + timedelta(days=60):
        annotate("warning", f"The signing certificate expires on {expires:%Y-%m-%d}. Create a new one soon.")
    say(f"Signing as {subject[1]}, valid until {expires:%Y-%m-%d}")
    return subject[2]


def make_certificate(
    work: Path,
    *,
    cn: str = "release-signing trial",
    ou: Optional[str] = None,
    days: int = 2,
    password: Optional[str] = None,
    prefix: str = "trial",
) -> tuple[bytes, str]:
    """Make a self-signed code-signing PKCS#12 bundle for trials or tests."""
    settings, key, certificate, bundle = (work / f"{prefix}.{ext}" for ext in ("cnf", "key", "pem", "p12"))
    subject = f"CN={cn}\n" + (f"OU={ou}\n" if ou else "")
    settings.write_text(
        f"[req]\nprompt=no\ndistinguished_name=name\nx509_extensions=use\n[name]\n{subject}"
        "[use]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=critical,codeSigning\n"
    )
    request = [OPENSSL, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", str(days), "-config", settings]
    run([*request, "-keyout", key, "-out", certificate])
    secret = password if password is not None else secrets.token_hex(16)
    run([OPENSSL, "pkcs12", "-export", "-inkey", key, "-in", certificate, "-out", bundle, "-passout", f"pass:{secret}"])
    return bundle.read_bytes(), secret


def trial_certificate(work: Path) -> tuple[bytes, str]:
    """Make a throwaway certificate, so a trial needs no secrets."""
    return make_certificate(work)


def sign_app(app: Path, settings: Settings, signer: Signer, work: Path) -> list[Code]:
    info = read_plist(app / "Contents" / "Info.plist")
    if info.get("CFBundleIdentifier") != settings.bundle:
        raise SigningError(f'{app.name} is "{info.get("CFBundleIdentifier")}", not "{settings.bundle}".')
    code = find_code(app)
    programs = [item.name for item in code if item.program]
    entitlements = match(settings.entitlements, programs, "macos.entitlements")
    identifiers = match(settings.identifiers, [item.name for item in code], "macos.identifiers")
    say(f"Signing {app.name}, {len(code)} item{'s' if len(code) != 1 else ''}")
    for name in programs:
        say(f"  {name}: {entitlements[name].name if name in entitlements else 'no entitlements'}")
    if signer.trial:
        entitlements = {name: trial_entitlements(entitlements.get(name), work) for name in programs}

    def sign(item: Code) -> None:
        name, file = identifiers.get(item.name), entitlements.get(item.name)
        options = ["--identifier", name] if name else ["--prefix", f"{settings.bundle}."]
        signer.sign(item.path, *options, *(["--entitlements", str(file)] if file else []))

    with ThreadPoolExecutor(max_workers=4) as pool:
        for _, level in itertools.groupby(code, key=lambda item: len(item.path.parts)):
            list(pool.map(sign, level))
    return code


def trial_entitlements(file: Optional[Path], work: Path) -> Path:
    """Let a program load libraries signed with the trial certificate, which has no Apple team."""
    contents = plistlib.dumps(
        {
            **(read_plist(file) if file else {}),
            "com.apple.security.cs.disable-library-validation": True,
        }
    )
    path = work / f"trial-{hashlib.sha256(contents).hexdigest()}.plist"
    path.write_bytes(contents)
    return path


def sign_archive(archive: Path, output: Path, tools: Mapping[str, str], signer: Signer, work: Path) -> list[Path]:
    """Copy a .tar.gz with its command-line tools signed. Its other files stay the same."""
    folder = work / archive.name
    folder.mkdir()
    signed = []
    with tarfile.open(archive, "r:gz") as source, output.open("wb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as packed:
            with tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as target:
                for member in source:
                    if not member.isfile():
                        target.addfile(member)
                        continue
                    name = PurePosixPath(member.name).name
                    file = folder / (name or "file")
                    with file.open("wb") as copy:
                        shutil.copyfileobj(source.extractfile(member), copy)  # type: ignore[arg-type]
                    if macho_type(file) in SIGNABLE:
                        if name not in tools or file in signed:
                            raise SigningError(f'{archive.name} has an unexpected program, {member.name}. Add it to "macos.cli".')
                        signer.sign(file, "--identifier", tools[name])
                        member.size = file.stat().st_size
                        signed.append(file)
                    with file.open("rb") as copy:
                        target.addfile(member, copy)
                    if file not in signed:
                        file.unlink()
    missing = set(tools) - {file.name for file in signed}
    if missing:
        raise SigningError(f"{archive.name} is missing {', '.join(sorted(missing))}.")
    say(f"Signed {archive.name}")
    return signed


def folder_size(folder: Path) -> int:
    return sum(path.lstat().st_size for path in folder.rglob("*") if path.is_file() and not path.is_symlink())


def build_dmg(app: Path, source: Optional[Path], output: Path, work: Path) -> None:
    """Put the signed app in a disk image. Reusing the original image keeps its window layout."""
    if source:
        image = work / "editable.dmg"
        run(["hdiutil", "convert", source, "-format", "UDRW", "-o", image])
        sectors = int(run(["hdiutil", "resize", "-limits", image]).stdout.split()[1])
        run(["hdiutil", "resize", "-sectors", sectors + (folder_size(app) + (64 << 20)) // 512, image])
        with mounted(image, work / "editable", writable=True) as volume:
            old = find_app(volume)
            if old.name != app.name:
                raise SigningError(f"The disk image contains {old.name}, not {app.name}.")
            shutil.rmtree(old)
            run(["ditto", app, old])
            shutil.rmtree(volume / ".fseventsd", ignore_errors=True)
        retry(lambda: run(["hdiutil", "convert", image, *COMPRESSED, "-ov", "-o", output]))
        image.unlink()
        return
    folder = work / "image"
    folder.mkdir()
    run(["ditto", app, folder / app.name])
    (folder / "Applications").symlink_to("/Applications")
    create = ["hdiutil", "create", "-volname", app.stem, "-srcfolder", folder, "-fs", "HFS+", *COMPRESSED]
    retry(lambda: run([*create, "-ov", output]))
    shutil.rmtree(folder)


# Notarization


class Notary:
    """Apple's notary service, through notarytool and an App Store Connect API key."""

    def __init__(self, values: Mapping[str, str], work: Path) -> None:
        self.key = write_secret(work / "notary.p8", decode(NOTARY_SECRETS[0], values[NOTARY_SECRETS[0]]))
        self.options = ["--key", self.key, "--key-id", values[NOTARY_SECRETS[1]], "--issuer", values[NOTARY_SECRETS[2]]]

    def call(self, command: str, *arguments: Any, timeout: float = 120) -> dict[str, Any]:
        result = run(["xcrun", "notarytool", command, *arguments, *self.options, "--output-format", "json"], timeout=timeout)
        try:
            return json.loads(result.stdout)
        except ValueError as error:
            raise SigningError(f"notarytool {command} returned something unexpected:\n{result.stdout}") from error

    def submit(self, file: Path) -> str:
        identifier = retry(lambda: self.call("submit", file, timeout=3600), attempts=3, delay=10)["id"]
        say(f"Sent {file.name} to Apple. Submission {identifier}")
        return identifier

    def wait(self, submissions: Mapping[str, str], minutes: float) -> None:
        """Wait until Apple has accepted every submission."""
        deadline = time.monotonic() + minutes * 60
        waiting = dict(submissions)
        while waiting:
            for name, identifier in list(waiting.items()):
                try:
                    status = self.call("info", identifier).get("status")
                except SigningError as error:
                    annotate("warning", f"Could not read the status of {name}. Trying again. {error}")
                    continue
                if status == "In Progress":
                    continue
                self.report(name, identifier, status)
                del waiting[name]
            if waiting:
                if time.monotonic() > deadline:
                    raise StillWaiting(f"Apple is still checking {', '.join(sorted(waiting))} after {minutes:g} minutes.")
                time.sleep(min(15, max(1, deadline - time.monotonic())))

    def report(self, name: str, identifier: str, status: Optional[str]) -> None:
        try:
            log = retry(lambda: self.call("log", identifier), delay=5)
        except SigningError as error:
            annotate("warning", f"Could not read Apple's log for {name}. {error}")
            log = {}
        issues = [
            f"{issue.get('severity')}: {issue.get('path')}: {issue.get('message')} ({issue.get('architecture')})"
            for issue in log.get("issues") or []
        ]
        if status != "Accepted":
            raise SigningError("\n".join([f"Apple rejected {name}: {log.get('statusSummary') or status}", *issues]))
        for issue in issues:
            annotate("warning", issue)
        say(f"Apple accepted {name}")


def staple(path: Path) -> None:
    """Attach Apple's ticket, so the file opens without a network connection."""
    # The ticket can take a little while to reach every Apple server.
    retry(lambda: run(["xcrun", "stapler", "staple", path]), attempts=6, delay=5)
    run(["xcrun", "stapler", "validate", path])


# Checking the finished files


def check_signatures(paths: Sequence[Path], team: str) -> None:
    """Confirm each signature has the right team, the hardened runtime and a timestamp."""
    listing = run(["codesign", "--display", "--verbose=4", *paths]).stderr
    entries = re.split(r"^(?=Executable=)", listing, flags=re.M)[1:]
    if len(entries) != len(paths):
        raise SigningError(f"Expected {len(paths)} signatures but found {len(entries)}.")
    problems = []
    for entry in entries:
        name = entry.splitlines()[0].partition("=")[2]
        if f"TeamIdentifier={team}\n" not in entry:
            problems.append(f"{name} is not signed by team {team}.")
        if not re.search(r"flags=\S*\bruntime\b", entry):
            problems.append(f"{name} does not use the hardened runtime.")
        if not re.search(r"^Timestamp=", entry, re.M):
            problems.append(f"{name} has no secure timestamp.")
    if problems:
        raise SigningError("\n".join(problems))


def check_notarized(path: Path) -> None:
    command = ["codesign", "--verify", "--strict", "--check-notarization", "-R=notarized", path]
    retry(lambda: run(command), delay=5)


def check_gatekeeper(path: Path, *kind: str) -> None:
    """Ask Gatekeeper about a file, as macOS does when someone opens it."""
    result = run(["spctl", "--assess", "--verbose=4", *kind, path], check=False)
    output = result.stdout + result.stderr
    if "source=Notarized Developer ID" in output:
        return
    # GitHub's Mac runners turn Gatekeeper off. The notarization check still ran.
    if "disabled" in run(["spctl", "--status"], check=False).stdout:
        return
    raise SigningError(f"Gatekeeper would block {path.name}:\n{output.strip()}")


def check_app(app: Path, settings: Settings, *, trial: bool) -> None:
    run(["codesign", "--verify", "--deep", "--strict", app])
    if trial:
        return
    check_signatures([item.path for item in find_code(app)], settings.team)
    check_notarized(app)
    check_gatekeeper(app, "--type", "execute")


# Commands


def sign_release(
    settings: Settings,
    signer: Signer,
    *,
    app: Optional[Path],
    dmg: Optional[str],
    zip: Optional[str],
    archives: Sequence[Path],
    work: Path,
) -> tuple[Release, list[Path]]:
    """Sign everything. Return the release and the files Apple has to check."""
    release = Release(folder=work / "release", dmg=dmg, zip=zip)
    release.folder.mkdir()
    submit = []
    if app and dmg:
        if not settings.bundle:
            raise SigningError('Add "macos.bundleId" to the settings file.')
        signed = extract_app(app, work)
        code = sign_app(signed, settings, signer, work)
        run(["codesign", "--verify", "--deep", "--strict", signed])
        if not signer.trial:
            check_signatures([item.path for item in code], settings.team)
        image = release.folder / dmg
        build_dmg(signed, app if app.suffix.lower() == ".dmg" else None, image, work)
        signer.sign(image, runtime=False)
        shutil.rmtree(work / "app")
        submit.append(image)
    if archives:
        tools = work / "tools"
        tools.mkdir()
        for archive in archives:
            files = sign_archive(archive, release.folder / archive.name, settings.tools, signer, tools)
            if not signer.trial:
                check_signatures(files, settings.team)
            release.archives.append(archive.name)
        bundle = work / "tools.zip"
        run(["ditto", "-c", "-k", tools, bundle])
        submit.append(bundle)
    return release, submit


def finish_release(release: Release, settings: Settings, *, trial: bool, output: Path, work: Path) -> None:
    """Staple and check the files, then move them to the output folder."""
    if release.dmg:
        image = release.folder / release.dmg
        if not trial:
            staple(image)
            check_gatekeeper(image, "--type", "open", "--context", "context:primary-signature")
        with mounted(image, work / "finished") as volume:
            inside = find_app(volume)
            check_app(inside, settings, trial=trial)
            if release.zip:
                app = work / inside.name
                run(["ditto", inside, app])
        if release.zip:
            if not trial:
                staple(app)
            file = release.folder / release.zip
            run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", app, file])
            run(["ditto", "-x", "-k", file, work / "unzipped"])
            unzipped = work / "unzipped" / app.name
            run(["codesign", "--verify", "--deep", "--strict", unzipped])
            if not trial:
                run(["xcrun", "stapler", "validate", unzipped])
    for name in release.archives:
        folder = work / "checked" / name
        folder.mkdir(parents=True)
        with tarfile.open(release.folder / name, "r:gz") as archive:
            for member in archive:
                tool = PurePosixPath(member.name).name
                if member.isfile() and tool in settings.tools:
                    with (folder / tool).open("wb") as file:
                        shutil.copyfileobj(archive.extractfile(member), file)  # type: ignore[arg-type]
                    run(["codesign", "--verify", "--strict", folder / tool])
                    if not trial:
                        check_notarized(folder / tool)
    output.mkdir(parents=True, exist_ok=True)
    for name in [release.dmg, release.zip, *release.archives]:
        if name:
            shutil.move(str(release.folder / name), str(output / name))
            say(f"{sha256(output / name)}  {name}")


def sign(
    settings_file: Path,
    *,
    app: Optional[Path],
    dmg: Optional[str],
    zip: Optional[str],
    archives: Sequence[Path],
    output: Path,
    minutes: float,
    trial: bool,
    work: Path,
) -> None:
    settings = Settings.load(settings_file)
    if trial:
        certificate, password = trial_certificate(work)
    else:
        values = take_secrets([*CERTIFICATE_SECRETS, *NOTARY_SECRETS])
        certificate = decode(CERTIFICATE_SECRETS[0], values[CERTIFICATE_SECRETS[0]])
        password = values[CERTIFICATE_SECRETS[1]]
    with signing_keychain(certificate, password, settings.team, trial=trial, work=work) as signer:
        release, submit = sign_release(settings, signer, app=app, dmg=dmg, zip=zip, archives=archives, work=work)
    if trial:
        annotate("warning", "This is a trial. Don't publish these files.")
        finish_release(release, settings, trial=True, output=output, work=work)
        return
    notary = Notary(values, work)
    release.submissions = {file.name: notary.submit(file) for file in submit}
    try:
        notary.wait(release.submissions, minutes)
    except StillWaiting as error:
        kept = output / UNFINISHED
        if kept.exists():
            raise SigningError(f"{error} {kept} already holds another release.") from error
        release.save()
        output.mkdir(parents=True, exist_ok=True)
        shutil.move(str(release.folder), str(kept))
        raise StillWaiting(f"{error} The signed files are in {kept}. Run macos-resume to finish them.") from error
    finish_release(release, settings, trial=False, output=output, work=work)


def resume(settings_file: Path, *, output: Path, minutes: float, work: Path) -> None:
    """Finish a release that Apple was still checking."""
    settings = Settings.load(settings_file)
    release = Release.load(output / UNFINISHED)
    Notary(take_secrets(NOTARY_SECRETS), work).wait(release.submissions, minutes)
    finish_release(release, settings, trial=False, output=output, work=work)
    shutil.rmtree(release.folder)


def check_credentials(work: Path) -> None:
    """Confirm the certificate and the API key work, without signing a release."""
    values = take_secrets([*CERTIFICATE_SECRETS, *NOTARY_SECRETS])
    certificate = decode(CERTIFICATE_SECRETS[0], values[CERTIFICATE_SECRETS[0]])
    probe = work / "probe"
    shutil.copyfile("/usr/bin/true", probe)
    with signing_keychain(certificate, values[CERTIFICATE_SECRETS[1]], None, trial=False, work=work) as signer:
        signer.sign(probe, "--identifier", "release-signing.probe")
        check_signatures([probe], signer.team)
    say("The certificate works.")
    Notary(values, work).call("history")
    say("The App Store Connect API key works.")
