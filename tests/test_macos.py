import base64
import contextlib
import io
import json
import os
import plistlib
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from release_signing import cli, macos
from release_signing.common import SigningError

ROOT = Path(__file__).parents[1]
PASSWORD = "p12 password"
SHARED = Path()


def setUpModule():
    """Build the app once. Tests only read it."""
    global SHARED
    if sys.platform != "darwin":
        raise unittest.SkipTest("needs a Mac")
    SHARED = Path(tempfile.mkdtemp(prefix="macos-test-")).resolve()
    unittest.addModuleCleanup(shutil.rmtree, SHARED, ignore_errors=True)
    compile_code(SHARED / "tools/demo-1.0/demo")
    (SHARED / "tools/demo-1.0/README.md").write_text("read me\n")
    with tarfile.open(SHARED / "demo-1.0.tar.gz", "w:gz") as archive:
        archive.add(SHARED / "tools/demo-1.0", "demo-1.0")
    build_app(SHARED, SHARED / "tools/demo-1.0/demo")
    (SHARED / "app.plist").write_bytes(plistlib.dumps({"com.apple.security.cs.allow-jit": True}))
    settings = {
        "teamId": "TESTTEAM01",
        "bundleId": "com.example.demo",
        "entitlements": {".": "app.plist", "*/Demo Helper.app": "app.plist"},
        "identifiers": {"Contents/Resources/worker/worker": "com.example.worker"},
        "cli": {"demo": "com.example.cli"},
    }
    (SHARED / "release-signing.json").write_text(json.dumps({"macos": settings}))


def tool(*command):
    return subprocess.run([str(part) for part in command], check=True, capture_output=True, text=True)


def compile_code(path, *options, source="int main(void) { return 0; }\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    code = path.parent / f"{path.name}.c"
    code.write_text(source)
    # clang leaves empty folders in TMPDIR when it builds for two architectures.
    environment = {**os.environ, "TMPDIR": str(SHARED)}
    command = ["/usr/bin/clang", "-arch", "arm64", "-arch", "x86_64", *options, "-o", path, code]
    subprocess.run([str(part) for part in command], check=True, env=environment)
    code.unlink()


def write_info(folder, name, identifier):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleExecutable": name, "CFBundleIdentifier": identifier, "CFBundlePackageType": "APPL"})
    )


def build_app(folder, program):
    """Build an app with every kind of nested code the tool has to find."""
    app = folder / "Demo.app"
    contents = app / "Contents"
    library = "int answer(void) { return 42; }\n"
    version = contents / "Frameworks/Demo.framework/Versions/A"
    helper = contents / "Frameworks/Demo Helper.app/Contents"
    worker = contents / "Resources/worker"
    compile_code(version / "Demo", "-dynamiclib", "-install_name", "@rpath/Demo.framework/Versions/A/Demo", source=library)
    write_info(version / "Resources", "Demo", "com.example.demo.framework")
    (version.parent / "Current").symlink_to("A")
    for name in ("Demo", "Resources"):
        (version.parents[1] / name).symlink_to(f"Versions/Current/{name}")
    main = '#include <stdio.h>\nint answer(void);\nint main(void) { printf("%d\\n", answer()); return 0; }\n'
    compile_code(contents / "MacOS/Demo", version / "Demo", "-Wl,-rpath,@executable_path/../Frameworks", source=main)
    write_info(contents, "Demo", "com.example.demo")
    write_info(helper, "Demo Helper", "com.example.demo.helper")
    compile_code(worker / "lib/module.so", "-bundle", source=library)
    for copy in (version / "Helpers/tool", helper / "MacOS/Demo Helper", worker / "worker"):
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(program, copy)
    (worker / "lib/link.so").symlink_to("module.so")
    (worker / "lib/module.so").chmod(0o444)
    (contents / "Resources/Thing.class").write_bytes(bytes.fromhex("cafebabe00000041") + b"java")
    (contents / "Resources/notes.txt").write_text("notes\n")
    tool("xattr", "-w", "com.apple.ResourceFork", "x", contents / "Resources/notes.txt")
    return app


def details(path):
    return tool("codesign", "--display", "--verbose=4", path).stderr


def entitlements(path):
    output = subprocess.run(["codesign", "--display", "--entitlements", "-", "--xml", str(path)], capture_output=True).stdout
    return plistlib.loads(output) if output else {}


class MacTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="macos-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.app, self.archive = SHARED / "Demo.app", SHARED / "demo-1.0.tar.gz"
        self.settings = SHARED / "release-signing.json"
        self.output = self.folder / "signed"
        self.temporary = self.folder / "temporary"
        self.temporary.mkdir()
        patches = [
            mock.patch.dict(os.environ, {"TMPDIR": str(self.temporary), "GITHUB_ACTIONS": ""}),
            mock.patch.object(tempfile, "tempdir", str(self.temporary)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        keychains = tool("security", "list-keychains", "-d", "user").stdout
        self.addCleanup(lambda: self.assertEqual(tool("security", "list-keychains", "-d", "user").stdout, keychains))

    def run_tool(self, *arguments):
        self.printed = io.StringIO()
        command, *options = map(str, arguments)
        if command != "macos-check":
            options = ["--settings", str(self.settings), *options]
        with contextlib.redirect_stdout(self.printed), contextlib.redirect_stderr(self.printed):
            status = cli.main([command, *options])
        self.printed = self.printed.getvalue()
        self.assertEqual(list(self.temporary.iterdir()), [], "The tool left files behind.")
        return status

    def sign(self, *arguments):
        status = self.run_tool("macos", *arguments, "--output", self.output)
        self.assertEqual(status, 0, self.printed)

    @contextlib.contextmanager
    def opened(self, image):
        mount = self.folder / "volume"
        mount.mkdir()
        tool("hdiutil", "attach", image, "-mountpoint", mount, "-nobrowse", "-readonly")
        try:
            yield mount
        finally:
            tool("hdiutil", "detach", mount, "-force")
            mount.rmdir()


class SigningTest(MacTest):
    def test_finds_all_code_deepest_first(self):
        names = [item.name for item in macos.find_code(self.app)]
        frameworks, worker = "Contents/Frameworks", "Contents/Resources/worker"
        self.assertCountEqual(
            names,
            [
                f"{frameworks}/Demo.framework/Versions/A/Helpers/tool",
                f"{frameworks}/Demo.framework/Versions/A",
                f"{frameworks}/Demo Helper.app",
                f"{worker}/lib/module.so",
                f"{worker}/worker",
                ".",
            ],
        )
        self.assertEqual(names[0], f"{frameworks}/Demo.framework/Versions/A/Helpers/tool")
        self.assertEqual(names[-1], ".")
        programs = {item.name for item in macos.find_code(self.app) if item.program}
        self.assertNotIn(f"{worker}/lib/module.so", programs)
        self.assertNotIn(f"{frameworks}/Demo.framework/Versions/A", programs)

    def test_signs_a_disk_image_and_keeps_its_layout(self):
        content = self.folder / "content"
        content.mkdir()
        tool("ditto", self.app, content / "Demo.app")
        (content / ".background.tiff").write_bytes(b"window layout")
        source = self.folder / "source.dmg"
        tool("hdiutil", "create", "-volname", "Demo 1.0", "-srcfolder", content, "-fs", "HFS+", source)
        before = macos.sha256(source)

        self.sign("--app", source, "--dmg", "Demo.dmg", "--zip", "Demo.zip", "--trial")

        self.assertEqual(macos.sha256(source), before)
        self.assertIn("Authority=release-signing trial", details(self.output / "Demo.dmg"))
        tool("ditto", "-x", "-k", self.output / "Demo.zip", self.folder / "zip")
        with self.opened(self.output / "Demo.dmg") as volume:
            self.assertEqual((volume / ".background.tiff").read_bytes(), b"window layout")
            for app in (volume / "Demo.app", self.folder / "zip/Demo.app"):
                tool("codesign", "--verify", "--deep", "--strict", app)
                for item in macos.find_code(app):
                    self.assertRegex(details(item.path), r"flags=0x10000\(runtime\)", item.name)
                self.assertIs(entitlements(app)["com.apple.security.cs.allow-jit"], True)
                self.assertNotIn("com.apple.security.cs.allow-jit", entitlements(app / "Contents/Resources/worker/worker"))
                self.assertEqual(entitlements(app / "Contents/Resources/worker/lib/module.so"), {})
                self.assertIn("Identifier=com.example.worker\n", details(app / "Contents/Resources/worker/worker"))
                self.assertIn("Identifier=com.example.demo.module\n", details(app / "Contents/Resources/worker/lib/module.so"))
                self.assertEqual(tool(app / "Contents/MacOS/Demo").stdout, "42\n")

    def test_makes_a_disk_image_when_there_was_none(self):
        self.sign("--app", self.app, "--dmg", "Demo.dmg", "--trial")
        with self.opened(self.output / "Demo.dmg") as volume:
            self.assertEqual(os.readlink(volume / "Applications"), "/Applications")
            tool("codesign", "--verify", "--deep", "--strict", volume / "Demo.app")

    def test_reads_zip_and_pkg(self):
        zipped = self.folder / "source.zip"
        tool("ditto", "-c", "-k", "--keepParent", self.app, zipped)
        package = self.folder / "source.pkg"
        tool("pkgbuild", "--component", self.app, "--install-location", "/Applications", package)
        for source in (zipped, package):
            with self.subTest(source.suffix):
                work = self.folder / f"work{source.suffix}"
                work.mkdir()
                app = macos.extract_app(source, work)
                self.assertEqual(app.name, "Demo.app")
                self.assertEqual(len(macos.find_code(app)), 6)
                self.assertEqual(tool("xattr", "-r", app).stdout.replace("com.apple.provenance", "").count("com.apple"), 0)

    def test_signs_command_line_tools(self):
        self.sign("--cli", self.archive, "--trial")
        with tarfile.open(self.archive) as before, tarfile.open(self.output / self.archive.name) as after:
            self.assertEqual(after.getnames(), before.getnames())
            for old, new in zip(before, after):
                self.assertEqual((old.mode, old.mtime, old.type), (new.mode, new.mtime, new.type))
            self.assertEqual(after.extractfile("demo-1.0/README.md").read(), b"read me\n")
            binary = self.folder / "demo"
            binary.write_bytes(after.extractfile("demo-1.0/demo").read())
        self.assertRegex(details(binary), r"Identifier=com\.example\.cli\n")
        self.assertRegex(details(binary), r"flags=0x10000\(runtime\)")

    def test_rejects_the_wrong_input(self):
        original = self.settings
        self.addCleanup(setattr, self, "settings", original)

        def settings(**changes):
            values = json.loads(original.read_text())
            values["macos"].update(changes)
            path = SHARED / f"{self.id()}.json"
            path.write_text(json.dumps(values))
            return path

        app = ["macos", "--app", self.app, "--dmg", "Demo.dmg", "--trial", "--output", self.output]
        tools = ["macos", "--cli", self.archive, "--trial", "--output", self.output]
        for change, arguments, message in (
            ({"bundleId": "com.example.other"}, app, 'not "com.example.other"'),
            ({"entitlements": {"*/Renamed.app": "app.plist"}}, app, "does not match anything"),
            ({"entitlements": {".": "missing.plist"}}, app, "missing.plist does not exist"),
            ({"cli": {"other": "com.example.other"}}, tools, "unexpected program, demo-1.0/demo"),
            ({"cli": {"demo": "a.b", "extra": "a.c"}}, tools, "missing extra"),
        ):
            with self.subTest(message):
                self.settings = settings(**change)
                self.assertEqual(self.run_tool(*arguments), 1)
                self.assertIn(message, self.printed)
                self.assertFalse(self.output.exists())


class ReleaseTest(MacTest):
    """Run the release path with a stand-in for Apple."""

    def setUp(self):
        super().setUp()
        self.apple = self.folder / "apple"
        self.apple.mkdir()
        for name in ("xcrun", "spctl", "codesign"):
            (self.apple / name).symlink_to(ROOT / "tests/fake_apple.py")
        self.answer(["Accepted"])
        self.secrets = {
            "APPLE_SIGNING_CERTIFICATE_P12_BASE64": self.certificate("TESTTEAM01"),
            "APPLE_SIGNING_CERTIFICATE_PASSWORD": PASSWORD,
            "APPLE_API_PRIVATE_KEY_BASE64": base64.b64encode(b"private key").decode(),
            "APPLE_API_KEY_ID": "KEYID",
            "APPLE_API_ISSUER": "ISSUER",
        }
        path = f"{self.apple}:{os.environ['PATH']}"
        environment = mock.patch.dict(os.environ, {"PATH": path, "FAKE_APPLE": str(self.apple), **self.secrets})
        environment.start()
        self.addCleanup(environment.stop)
        sleep = mock.patch("time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def answer(self, statuses, issues=None):
        (self.apple / "statuses.json").write_text(json.dumps(statuses))
        (self.apple / "log.json").write_text(json.dumps({"statusSummary": "Archive contains errors", "issues": issues}))

    def certificate(self, team, name="Developer ID Application", days=365):
        bundle, _ = macos.make_certificate(
            self.folder, cn=f"{name}: Example ({team})", ou=team, days=days, password=PASSWORD, prefix="c"
        )
        return base64.b64encode(bundle).decode()

    def calls(self, *words):
        calls = [json.loads(line) for line in (self.apple / "calls.jsonl").read_text().splitlines()]
        return [call for call in calls if [call["tool"], *call["arguments"]][: len(words)] == list(words)]

    def test_notarizes_staples_and_checks(self):
        self.answer(["In Progress", "Accepted"], [{"severity": "warning", "path": "Demo", "message": "Old SDK"}])
        self.sign("--app", self.app, "--dmg", "Demo.dmg", "--zip", "Demo.zip", "--cli", self.archive)

        self.assertCountEqual([path.name for path in self.output.iterdir()], ["Demo.dmg", "Demo.zip", self.archive.name])
        sent = [Path(call["arguments"][2]).name for call in self.calls("xcrun", "notarytool", "submit")]
        self.assertEqual(sent, ["Demo.dmg", "tools.zip"])
        stapled = [Path(call["arguments"][2]).name for call in self.calls("xcrun", "stapler", "staple")]
        self.assertEqual(stapled, ["Demo.dmg", "Demo.app"])
        validated = [Path(call["arguments"][2]).name for call in self.calls("xcrun", "stapler", "validate")]
        self.assertEqual(validated, ["Demo.dmg", "Demo.app", "Demo.app"])
        checked = [Path(call["arguments"][-1]).name for call in self.calls("codesign") if "-R=notarized" in call["arguments"]]
        self.assertEqual(checked, ["Demo.app", "demo"])
        self.assertIn("warning: warning: Demo: Old SDK", self.printed)
        for call in self.calls():
            self.assertFalse(set(self.secrets) & set(call["environment"]), "A command could read the secrets.")
        for secret in (PASSWORD, self.secrets["APPLE_API_PRIVATE_KEY_BASE64"]):
            self.assertNotIn(secret, (self.apple / "calls.jsonl").read_text() + self.printed)

    def test_explains_a_rejection(self):
        issue = {"severity": "error", "path": "tools.zip/demo", "message": "Not signed", "architecture": "arm64"}
        self.answer(["Invalid"], [issue])
        self.assertEqual(self.run_tool("macos", "--cli", self.archive, "--output", self.output), 1)
        message = "Apple rejected tools.zip: Archive contains errors\nerror: tools.zip/demo: Not signed (arm64)"
        self.assertIn(message, self.printed)
        self.assertFalse(self.output.exists())

    def test_a_missing_log_only_hides_the_reason(self):
        (self.apple / "log.json").unlink()
        self.sign("--cli", self.archive)
        self.assertIn("warning: Could not read Apple's log for tools.zip", self.printed)

        (self.apple / "statuses.json").write_text(json.dumps(["Invalid"]))
        with mock.patch.dict(os.environ, self.secrets):
            self.assertEqual(self.run_tool("macos", "--cli", self.archive, "--output", self.folder / "rejected"), 1)
        self.assertIn("Apple rejected tools.zip: Invalid", self.printed)
        self.assertFalse((self.folder / "rejected").exists())

    def test_resumes_after_a_long_wait(self):
        self.answer(["In Progress"])
        arguments = ["--app", self.app, "--dmg", "Demo.dmg", "--zip", "Demo.zip", "--cli", self.archive]
        status = self.run_tool("macos", *arguments, "--output", self.output, "--timeout", 0)
        self.assertEqual(status, cli.STILL_WAITING)
        self.assertIn("Run macos-resume", self.printed)
        self.assertEqual([path.name for path in self.output.iterdir()], ["unfinished"])

        self.answer(["Accepted"])
        with mock.patch.dict(os.environ, self.secrets):
            self.assertEqual(self.run_tool("macos-resume", "--output", self.output), 0, self.printed)
        self.assertCountEqual([path.name for path in self.output.iterdir()], ["Demo.dmg", "Demo.zip", self.archive.name])
        self.assertEqual(len(self.calls("xcrun", "notarytool", "submit")), 2)

    def test_refuses_a_certificate_from_another_team(self):
        with mock.patch.dict(os.environ, {"APPLE_SIGNING_CERTIFICATE_P12_BASE64": self.certificate("OTHERTEAM1")}):
            self.assertEqual(self.run_tool("macos", "--cli", self.archive, "--output", self.output), 1)
        self.assertIn("not a Developer ID Application certificate for team TESTTEAM01", self.printed)

    def test_checks_credentials(self):
        def check(certificate):
            with mock.patch.dict(os.environ, {**self.secrets, "APPLE_SIGNING_CERTIFICATE_P12_BASE64": certificate}):
                status = self.run_tool("macos-check")
            return status, self.printed

        for certificate, message in (
            (self.certificate("TESTTEAM01", "Apple Development"), "not a Developer ID Application certificate"),
            (base64.b64encode(b"nonsense").decode(), "did not open"),
        ):
            with self.subTest(message):
                status, printed = check(certificate)
                self.assertEqual(status, 1)
                self.assertIn(message, printed)
        status, printed = check(self.certificate("TESTTEAM01", days=30))
        self.assertEqual(status, 0, printed)
        self.assertIn("Signing as Developer ID Application: Example (TESTTEAM01)", printed)
        self.assertIn("Create a new one soon", printed)
        self.assertEqual(len(self.calls("xcrun", "notarytool", "history")), 1)

    def test_a_cancelled_job_leaves_nothing_behind(self):
        self.answer(["In Progress"])
        command = [sys.executable, str(ROOT / "release-signing"), "macos", "--settings", str(self.settings)]
        command += ["--cli", str(self.archive), "--output", str(self.output)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
        for line in process.stdout:
            if line.startswith("Sent tools.zip"):
                break
        self.assertNotEqual(list(self.temporary.iterdir()), [])
        process.send_signal(signal.SIGTERM)
        process.stdout.close()
        self.assertEqual(process.wait(30), 128 + signal.SIGTERM)
        self.assertEqual(list(self.temporary.iterdir()), [])


class CheckTest(unittest.TestCase):
    def test_signature_problems_are_named(self):
        listing = (
            "Executable=/a\nflags=0x10000(runtime) hashes=1\nTimestamp=now\nTeamIdentifier=TEAM\n"
            "Executable=/b\nflags=0x0(none) hashes=1\nTeamIdentifier=OTHER\n"
        )
        with mock.patch.object(macos, "run", return_value=mock.Mock(stderr=listing)):
            with self.assertRaises(SigningError) as failure:
                macos.check_signatures([Path("/a"), Path("/b")], "TEAM")
        self.assertEqual(
            str(failure.exception).splitlines(),
            ["/b is not signed by team TEAM.", "/b does not use the hardened runtime.", "/b has no secure timestamp."],
        )

    def test_gatekeeper_blocks(self):
        def answer(output, status):
            results = [mock.Mock(stdout="", stderr=output), mock.Mock(stdout=status, stderr="")]
            return mock.patch.object(macos, "run", side_effect=results)

        with answer("rejected\nsource=Unnotarized Developer ID", "assessments enabled"):
            with self.assertRaisesRegex(SigningError, "Gatekeeper would block"):
                macos.check_gatekeeper(Path("A.app"))
        with answer("accepted\noverride=security disabled", "assessments disabled"):
            macos.check_gatekeeper(Path("A.app"))


if __name__ == "__main__":
    unittest.main()
