import base64
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from release_signing import android, cli
from release_signing.common import SigningError

PASSWORD = "keystore password"


def tool(*command):
    return subprocess.run([str(part) for part in command], check=True, capture_output=True, text=True).stdout


def installed():
    try:
        return android.build_tools()
    except SigningError:
        return None


def platform_library():
    """Return the newest android.jar, which aapt2 needs to build an APK."""
    libraries = installed().parents[1].glob("platforms/android-*/android.jar")
    return max(libraries, key=lambda path: [int(part) for part in re.findall(r"\d+", path.parent.name)])


# Skipping in CI would hide a broken setup, so the tests run there even without the tools.
@unittest.skipUnless(installed() or os.environ.get("CI"), "needs the Android SDK")
class AndroidTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp(prefix="android-test-")).resolve()
        cls.addClassCleanup(shutil.rmtree, cls.folder, ignore_errors=True)
        cls.apk = cls.build("app-release-unsigned.apk")
        cls.debug = cls.build("debug.apk", 'android:debuggable="true"')
        cls.keystore, cls.fingerprint = cls.key("release")

    @classmethod
    def build(cls, name, attributes=""):
        manifest = cls.folder / "AndroidManifest.xml"
        manifest.write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"'
            ' android:versionCode="7" android:versionName="1.2.3"><uses-sdk android:minSdkVersion="24"'
            ' android:targetSdkVersion="35"/>'
            f'<application android:hasCode="false" android:label="Example" {attributes}/></manifest>'
        )
        apk = cls.folder / name
        tool(installed() / "aapt2", "link", "-o", apk, "-I", platform_library(), "--manifest", manifest)
        with zipfile.ZipFile(apk, "a") as archive:
            archive.writestr("lib/arm64-v8a/libexample.so", b"\x7fELF" + bytes(5000), zipfile.ZIP_STORED)
        return apk

    @classmethod
    def key(cls, name):
        keystore = cls.folder / f"{name}.p12"
        command = ["keytool", "-genkeypair", "-keystore", keystore, "-storetype", "PKCS12", "-storepass", PASSWORD]
        tool(*command, "-alias", "release", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30", "-dname", f"CN={name}")
        listing = tool("keytool", "-list", "-v", "-keystore", keystore, "-storepass", PASSWORD)
        fingerprint = re.search(r"SHA256: ([0-9A-F:]{95})", listing)[1]
        return base64.b64encode(keystore.read_bytes()).decode(), fingerprint

    def sign(self, apk, *, package="com.example.app", keystore=None, password=PASSWORD):
        settings = self.folder / "release-signing.json"
        settings.write_text(json.dumps({"android": {"package": package, "certificateSha256": self.fingerprint}}))
        self.output = Path(tempfile.mkdtemp(dir=self.folder)) / "signed.apk"
        secrets = {
            "ANDROID_KEYSTORE_BASE64": keystore or self.keystore,
            "ANDROID_KEYSTORE_PASSWORD": password,
            "ANDROID_KEY_ALIAS": "release",
        }
        printed = io.StringIO()
        arguments = ["android", "--settings", str(settings), "--apk", str(apk), "--output", str(self.output)]
        with mock.patch.dict(os.environ, secrets), contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            self.status = cli.main(arguments)
        return printed.getvalue()

    def test_aligns_and_signs(self):
        printed = self.sign(self.apk)
        self.assertEqual(self.status, 0, printed)
        self.assertIn("Signed com.example.app 1.2.3 (7)", printed)
        details = tool(android.build_tools() / "apksigner", "verify", "--print-certs", self.output)
        self.assertIn(self.fingerprint.replace(":", "").lower(), details)
        with zipfile.ZipFile(self.output) as archive, self.output.open("rb") as file:
            library = archive.getinfo("lib/arm64-v8a/libexample.so")
            file.seek(library.header_offset + 26)
            name, extra = (int.from_bytes(file.read(2), "little") for _ in range(2))
            self.assertEqual((library.header_offset + 30 + name + extra) % 16384, 0)

    def test_refuses_what_users_could_not_install_or_update(self):
        other, _ = self.key("other")
        for message, arguments in {
            'app-release-unsigned.apk is "com.example.app", not "com.example.other"': {"package": "com.example.other"},
            "app-release-unsigned.apk was signed by": {"keystore": other},
            "apksigner sign failed": {"password": "wrong"},
        }.items():
            with self.subTest(message):
                printed = self.sign(self.apk, **arguments)
                self.assertEqual(self.status, 1)
                self.assertIn(message, printed)
                self.assertFalse(self.output.exists())
        self.assertIn("is a debug or test build", self.sign(self.debug))


if __name__ == "__main__":
    unittest.main()
