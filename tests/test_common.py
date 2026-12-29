import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from release_signing import cli, common
from release_signing.common import CommandError, SigningError

KEYS = {"teamId": str, "entitlements": dict}


class SettingsTest(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "release-signing.json")
            path.write_text(text)
            return common.load_settings(path, "macos", KEYS)

    def test_reads_one_section(self):
        self.assertEqual(self.load('{"macos": {"teamId": "T"}, "android": {}}'), {"teamId": "T"})

    def test_rejects_mistakes(self):
        for text, message in {
            "{": "not valid JSON",
            '{"macos": {"teamID": "T"}}': 'unknown setting "macos.teamID"',
            '{"macos": {"teamId": ""}}': "is empty",
            '{"macos": {"entitlements": []}}': "wrong type",
            '{"mac": {}}': "can only contain",
            '{"android": {}}': 'no "macos" section',
        }.items():
            with self.subTest(text), self.assertRaisesRegex(SigningError, message):
                self.load(text)

    def test_patterns_must_match_exactly_one_way(self):
        names = [".", "Contents/Helper.app", "Contents/Resources/a/worker"]
        self.assertEqual(common.match({".": 1, "*/worker": 2}, names, "x"), {".": 1, names[2]: 2})
        with self.assertRaisesRegex(SigningError, "does not match anything"):
            common.match({"*/missing": 1}, names, "x")
        with self.assertRaisesRegex(SigningError, "Two patterns"):
            common.match({"*/worker": 1, "Contents/*": 2}, names, "x")


class SecretsTest(unittest.TestCase):
    def setUp(self):
        # Otherwise these values would also be hidden in the output of later tests.
        secrets = mock.patch.object(common, "_secrets", set())
        secrets.start()
        self.addCleanup(secrets.stop)

    def test_leave_the_environment(self):
        with mock.patch.dict(os.environ, {"FIRST": "one\n", "SECOND": "two"}):
            self.assertEqual(common.take_secrets(["FIRST", "SECOND"]), {"FIRST": "one", "SECOND": "two"})
            self.assertNotIn("FIRST", os.environ)

    def test_missing_ones_are_named(self):
        with mock.patch.dict(os.environ, {"FIRST": "one"}), self.assertRaisesRegex(SigningError, "missing: SECOND"):
            common.take_secrets(["FIRST", "SECOND"])

    def test_never_appear_in_errors(self):
        with mock.patch.dict(os.environ, {"FIRST": "correct horse"}):
            common.take_secrets(["FIRST"])
        script = "import sys; sys.exit('bad password correct horse')"
        with self.assertRaises(CommandError) as failure:
            common.run([sys.executable, "-c", script, "correct horse"])
        self.assertNotIn("correct horse", str(failure.exception))
        self.assertIn("bad password ***", str(failure.exception))

    def test_base64_mistakes_are_reported(self):
        self.assertEqual(common.decode("KEY", "aGVs\nbG8="), b"hello")
        with self.assertRaisesRegex(SigningError, "KEY is not valid base64"):
            common.decode("KEY", "not base64!")

    def test_write_secret_creates_an_owner_only_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = common.write_secret(Path(folder, "secret.bin"), b"top secret")
            self.assertEqual(path.read_bytes(), b"top secret")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                common.write_secret(path, b"again")


class CommandTest(unittest.TestCase):
    def test_retry_stops_at_other_errors(self):
        calls = []

        def fail():
            calls.append(1)
            raise CommandError("tool", 1, "disk full")

        with mock.patch("time.sleep"), self.assertRaises(CommandError):
            common.retry(fail, only=common.re.compile("timestamp"))
        self.assertEqual(len(calls), 1)
        with mock.patch("time.sleep"), self.assertRaises(CommandError):
            common.retry(fail, attempts=3)
        self.assertEqual(len(calls), 4)

    def test_missing_tool(self):
        with self.assertRaisesRegex(SigningError, "no-such-tool is not installed"):
            common.run(["no-such-tool"])

    def test_errors_become_github_annotations(self):
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), contextlib.redirect_stdout(output):
            common.annotate("error", "100%\nbroken")
        self.assertEqual(output.getvalue(), "::error::100%25%0Abroken\n")

    def test_arguments_are_checked(self):
        for arguments in (
            ["macos"],
            ["macos", "--app", "A.app"],
            ["macos", "--app", "A.app", "--dmg", "folder/A.dmg"],
            ["macos", "--cli", "a.tar.gz", "--zip", "a.zip"],
        ):
            with self.subTest(arguments), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.main(arguments)

    def test_example_settings_are_valid(self):
        example = json.loads((Path(__file__).parents[1] / "docs" / "release-signing.example.json").read_text())
        self.assertEqual(set(example), {"macos", "android"})


if __name__ == "__main__":
    unittest.main()
