"""Run the script inside each action with stand-ins for release-signing and locket."""

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
FAKE = "#!/usr/bin/env python3\nimport json, os, sys\nprint(json.dumps([os.path.basename(sys.argv[0]), *sys.argv[1:]]))\n"
SHARED = ["--settings", "release-signing.json", "--output", "signed", "--timeout", "60"]


class ActionTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="action-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        for name in ("release-signing", "locket"):
            (self.folder / name).write_text(FAKE)
            (self.folder / name).chmod(0o755)

    def run_action(self, name, **inputs):
        """Run the action's script as a runner does, with its defaults and these inputs."""
        text = (ROOT / name / "action.yml").read_text()
        (self.folder / "step.sh").write_text(textwrap.dedent(text.split("      run: |\n", 1)[1]))
        (self.folder / name).mkdir(exist_ok=True)
        environment = {"PATH": f"{self.folder}:{os.environ['PATH']}", "GITHUB_ACTION_PATH": str(self.folder / name)}
        for line in text.split("      env:\n", 1)[1].split("      run: |", 1)[0].splitlines():
            variable, _, value = line.strip().partition(": ")
            if variable.startswith("SIGNING_"):
                key = value.removeprefix("${{ inputs.").removesuffix(" }}")
                default = text.split(f"\n  {key}:\n", 1)[1].split("default: ", 1)
                environment[variable] = inputs.get(key, default[1].splitlines()[0].strip('"') if len(default) == 2 else "")
        command = ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(self.folder / "step.sh")]
        result = subprocess.run(command, env=environment, cwd=self.folder, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_signs_a_mac_release(self):
        call = self.run_action("macos", app="my app.dmg", dmg="Example.dmg", cli="one.tar.gz\ntwo.tar.gz\n")
        files = ["--app", "my app.dmg", "--dmg", "Example.dmg", "--cli", "one.tar.gz", "--cli", "two.tar.gz"]
        self.assertEqual(call, ["release-signing", "macos", *SHARED, *files])
        call = self.run_action("macos", app="a.app", dmg="A.dmg", zip="A.zip", trial="true")
        self.assertEqual(call[-7:], ["--app", "a.app", "--dmg", "A.dmg", "--zip", "A.zip", "--trial"])

    def test_finishes_an_earlier_attempt(self):
        (self.folder / "signed/unfinished").mkdir(parents=True)
        (self.folder / "signed/unfinished/state.json").write_text("{}")
        call = self.run_action("macos", app="a.dmg", dmg="A.dmg")
        self.assertEqual(call, ["release-signing", "macos-resume", *SHARED])

    def test_reads_secrets_with_locket(self):
        locket = "--owner abc\n--folder packages\n"
        source = ["locket", "ci", "exec", "--owner", "abc", "--folder", "packages", "--all-profile-secrets", "--"]
        tool = str(self.folder / "macos/../release-signing")
        call = self.run_action("macos", cli="one.tar.gz", locket=locket)
        self.assertEqual(call, [*source, tool, "macos", *SHARED, "--cli", "one.tar.gz"])
        android = ["android", "--settings", "release-signing.json", "--apk", "in.apk", "--output", "out.apk"]
        self.assertEqual(self.run_action("android", apk="in.apk", output="out.apk")[1:], android)
        call = self.run_action("android", apk="in.apk", output="out.apk", locket=locket)
        self.assertEqual(call, [*source, str(self.folder / "android/../release-signing"), *android])


if __name__ == "__main__":
    unittest.main()
