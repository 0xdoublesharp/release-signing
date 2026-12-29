#!/usr/bin/env python3
"""Stand in for Apple's tools, so release tests need no account or network.

Tests link this file as xcrun, spctl and codesign, and put those links first in PATH.
Real codesign still signs. This only fills in what an Apple certificate would add.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

folder = Path(os.environ["FAKE_APPLE"])
name, arguments = Path(sys.argv[0]).name, sys.argv[1:]
with (folder / "calls.jsonl").open("a") as log:
    log.write(json.dumps({"tool": name, "arguments": arguments, "environment": sorted(os.environ)}) + "\n")


def notarytool(command, *rest):
    if command == "submit":
        return {"id": f"id-{Path(rest[0]).name}", "message": "Successfully uploaded file"}
    if command == "info":
        statuses = json.loads((folder / "statuses.json").read_text())
        status = statuses.pop(0) if len(statuses) > 1 else statuses[0]
        (folder / "statuses.json").write_text(json.dumps(statuses))
        return {"id": rest[0], "status": status}
    if command == "log":
        return json.loads((folder / "log.json").read_text())
    return {"history": []}


if name == "xcrun":
    if arguments[:2] == ["notarytool", "log"] and not (folder / "log.json").exists():
        sys.exit("Submission log is not yet available")
    if arguments[0] == "notarytool":
        print(json.dumps(notarytool(*arguments[1:])))
elif name == "spctl":
    print("accepted\nsource=Notarized Developer ID")
elif "--check-notarization" not in arguments:
    real = ["--timestamp=none" if argument == "--timestamp" else argument for argument in arguments]
    result = subprocess.run(["/usr/bin/codesign", *real], capture_output=True, text=True)
    if "--display" in arguments:
        team = "TeamIdentifier=TESTTEAM01\nTimestamp=Dec 24, 2026 at 12:00:00\n"
        result.stderr = result.stderr.replace("TeamIdentifier=not set\n", team)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    sys.exit(result.returncode)
