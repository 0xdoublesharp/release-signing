import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
APPLE = ["APPLE_API_PRIVATE_KEY_BASE64", "APPLE_API_KEY_ID", "APPLE_API_ISSUER"]
FAKE = '''#!/usr/bin/env python3
"""Stand in for locket and gh. Keep values in a file, and log every command line."""
import json, os, sys
from pathlib import Path

folder = Path(os.environ["FAKE_FOLDER"])
name, arguments = Path(sys.argv[0]).name, sys.argv[1:]
with (folder / "calls.jsonl").open("a") as log:
    log.write(json.dumps([name, *arguments]) + "\\n")
file = folder / f"{name}.json"
values = json.loads(file.read_text()) if file.exists() else {}
option = lambda key: arguments[arguments.index(key) + 1] if key in arguments else ""

if name == "gh" and arguments[:2] == ["secret", "set"]:
    if not os.environ.get("HOME"):
        sys.exit("To get started with GitHub CLI, please run: gh auth login")
    values["/".join([option("--repo"), option("--env"), arguments[2]])] = sys.stdin.read()
elif arguments[0] == "set":
    key = f"{option('--profile')}/{arguments[1]}"
    if key in values and "--upsert" not in arguments:
        sys.exit(f"{key} already exists")
    values[key] = sys.stdin.read()
elif arguments[0] == "list":
    profile = option("--profile")
    if profile not in values.get("profiles", []):
        sys.exit("profile not found")
    print(json.dumps([{"name": key.split("/")[1]} for key in values if key.startswith(f"{profile}/")]))
elif arguments[:2] == ["profile", "create"]:
    values.setdefault("profiles", []).append(arguments[2])
elif arguments[0] == "init":
    Path("locket.toml").write_text("")
elif arguments[0] == "link":
    values[f"apple/{arguments[1]}"] = f"shared {arguments[2]}"
elif arguments[0] == "run":
    split = arguments.index("--")
    names = [arguments[i + 1] for i in range(split) if arguments[i] == "--secret"]
    secrets = {key: values[f"{option('--profile')}/{key}"] for key in names}
    strict = {"PATH": os.environ["PATH"], "FAKE_FOLDER": os.environ["FAKE_FOLDER"]}
    os.execvpe(arguments[split + 1], arguments[split + 1 :], {**strict, **secrets})
file.write_text(json.dumps(values))
'''


@unittest.skipUnless(shutil.which("keytool") or os.environ.get("CI"), "needs Java")
class SecretsScriptTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="secrets-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        # Work in a copy, because Locket writes its project file next to the script.
        self.checkout = self.folder / "checkout"
        (self.checkout / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/secrets.sh", self.checkout / "scripts")
        tool = self.checkout / "release-signing"
        tool.write_text('#!/usr/bin/env bash\necho "signing $* with ${!APPLE_*} ${!ANDROID_KEY*}"\n')
        tool.chmod(0o755)
        commands = self.folder / "bin"
        commands.mkdir()
        for name in ("locket", "gh"):
            (commands / name).write_text(FAKE)
            (commands / name).chmod(0o755)
        path = f"{commands}:{os.environ['PATH']}"
        self.environment = {**os.environ, "PATH": path, "FAKE_FOLDER": str(self.folder), "TMPDIR": str(self.folder)}

    def script(self, *arguments, value=""):
        command = [str(self.checkout / "scripts/secrets.sh"), *arguments]
        return subprocess.run(command, input=value, env=self.environment, capture_output=True, text=True)

    def values(self, name):
        return json.loads((self.folder / f"{name}.json").read_text())

    def calls(self):
        return [json.loads(line) for line in (self.folder / "calls.jsonl").read_text().splitlines()]

    def test_saves_the_apple_certificate_and_copies_it_to_github(self):
        certificate = self.folder / "certificate.p12"
        certificate.write_bytes(bytes(range(256)) * 20)
        result = self.script("save-apple", str(certificate), value="the password")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("signing macos-check with APPLE_API_ISSUER", result.stdout)
        saved = self.values("locket")
        self.assertEqual(base64.b64decode(saved["apple/APPLE_SIGNING_CERTIFICATE_P12_BASE64"]), certificate.read_bytes())
        self.assertNotIn("\n", saved["apple/APPLE_SIGNING_CERTIFICATE_P12_BASE64"])
        self.assertEqual(saved["apple/APPLE_SIGNING_CERTIFICATE_PASSWORD"], "the password")
        self.assertEqual(self.script("save-apple", str(certificate), value="renewed").returncode, 0)
        self.assertEqual(self.values("locket")["apple/APPLE_SIGNING_CERTIFICATE_PASSWORD"], "renewed")

        result = self.script("copy", "apple", "example/private")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.script("copy", "apple", "example/public", "release")
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = self.values("gh")
        names = [*APPLE, "APPLE_SIGNING_CERTIFICATE_P12_BASE64", "APPLE_SIGNING_CERTIFICATE_PASSWORD"]
        for place in ("example/private//", "example/public/release/"):
            for name in names:
                self.assertEqual(sent[place + name], self.values("locket")[f"apple/{name}"])
        policy = ["--method", "POST", "repos/example/public/environments/release/deployment-branch-policies"]
        self.assertIn(["gh", "api", "--silent", *policy, "-f", "name=v*", "-f", "type=tag"], self.calls())
        for value in self.values("locket").values():
            self.assertNotIn(value, json.dumps(self.calls()))

    def test_creates_an_android_key_once(self):
        result = self.script("new-android", "example")
        self.assertEqual(result.returncode, 0, result.stderr)
        saved = self.values("locket")
        store = self.folder / "check.p12"
        store.write_bytes(base64.b64decode(saved["android-example/ANDROID_KEYSTORE_BASE64"]))
        password = saved["android-example/ANDROID_KEYSTORE_PASSWORD"]
        alias = saved["android-example/ANDROID_KEY_ALIAS"]
        command = ["keytool", "-list", "-v", "-keystore", str(store), "-storepass", password, "-alias", alias]
        listing = subprocess.run(command, check=True, capture_output=True, text=True).stdout
        fingerprint = result.stdout.splitlines()[1]
        self.assertRegex(fingerprint, r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        self.assertIn(fingerprint, listing)
        self.assertIn("4096-bit RSA", listing)
        self.assertNotIn(password, result.stdout + result.stderr + json.dumps(self.calls()))
        self.assertEqual(sorted(path.name for path in self.folder.iterdir() if path.name.startswith("tmp")), [])

        again = self.script("new-android", "example")
        self.assertEqual(again.returncode, 1)
        self.assertIn("example already has a key, so keep using it", again.stderr)
        self.assertEqual(self.values("locket"), saved)

        # A run that stopped before it saved the key can start over.
        del saved["android-example/ANDROID_KEYSTORE_BASE64"]
        (self.folder / "locket.json").write_text(json.dumps(saved))
        self.assertEqual(self.script("new-android", "example").returncode, 0)
        self.assertIn("android-example/ANDROID_KEYSTORE_BASE64", self.values("locket"))

    def test_runs_the_tool_with_one_profile(self):
        for name in ("ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_ALIAS"):
            subprocess.run(["locket", "set", name, "--profile", "android-example"], input="x", env=self.environment, text=True)
        result = self.script("run", "android-example", "android", "--apk", "my app.apk")
        self.assertIn("signing android --apk my app.apk with", result.stdout)
        self.assertIn("ANDROID_KEYSTORE_BASE64", result.stdout)

    def test_explains_mistakes(self):
        for arguments in ((), ("copy", "apple"), ("run", "apple"), ("unknown",)):
            with self.subTest(arguments):
                result = self.script(*arguments)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Usage:", result.stderr)
        self.assertIn("The profile must be apple or android-APP", self.script("copy", "mac", "a/b").stderr)


if __name__ == "__main__":
    unittest.main()
