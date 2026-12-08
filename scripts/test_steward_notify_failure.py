#!/usr/bin/env python3
"""notify-failure.sh skips a steward failure mail only for a run whose report was sent."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "notify-failure.sh"
INVOCATION = "0123456789abcdef" * 2   # a systemd InvocationID shape (32 hex)

FAKE_SYSTEMCTL = """#!/usr/bin/env bash
case "$*" in
  *InvocationID*) printf '%s\\n' "$FAKE_INVOCATION" ;;
  *LoadState*) echo loaded ;;
  *Result*) echo exit-code ;;
esac
"""
FAKE_SEND = """import sys
from pathlib import Path
Path(__file__).with_name("sent.txt").write_text(sys.argv[sys.argv.index("--subject") + 1])
"""


class NotifyFailureSteward(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        for name, body in (("systemctl", FAKE_SYSTEMCTL),
                           ("journalctl", "#!/usr/bin/env bash\necho journal line\n")):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        (self.root / "scripts").mkdir()
        (self.root / "scripts" / "send_digest.py").write_text(FAKE_SEND)
        self.runs = self.root / "runs"
        self.env = {
            **os.environ,
            "HOME": str(self.root),
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "XDG_STATE_HOME": str(self.root / "state"),
            "STEWARD_RUN_BASE": str(self.runs),
            "FAKE_INVOCATION": INVOCATION,
        }

    def marker(self, invocation, **extra):
        run_dir = self.runs / "2026-12-07"
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "08-sent.json").write_text(json.dumps({
            "subject": "Homelab Steward 2026-12-07 — All good",
            "sent_at": "2026-12-07T05:40:00+00:00", "invocation_id": invocation, **extra}))

    def notify(self, unit):
        result = subprocess.run(["bash", str(SCRIPT), unit], env=self.env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = self.root / "scripts" / "sent.txt"
        return result.stdout, sent.read_text() if sent.exists() else None

    def test_failure_after_this_runs_report_is_logged_not_mailed(self):
        self.marker(INVOCATION)
        stdout, sent = self.notify("homelab-steward.service")
        self.assertIsNone(sent)
        self.assertIn("already sent its report", stdout)

    def test_report_from_another_run_or_none_still_mails(self):
        for marker in ("f" * 32, None):
            with self.subTest(marker=marker):
                shutil.rmtree(self.root / "state", ignore_errors=True)  # rate-limit state
                (self.root / "scripts" / "sent.txt").unlink(missing_ok=True)
                if marker:
                    self.marker(marker)
                else:
                    (self.runs / "2026-12-07" / "08-sent.json").unlink(missing_ok=True)
                _, sent = self.notify("homelab-steward.service")
                self.assertIn("homelab-steward.service FAILED", sent)

    def test_other_units_ignore_the_steward_marker(self):
        self.marker(INVOCATION)
        _, sent = self.notify("security-watch.service")
        self.assertIn("security-watch.service FAILED", sent)

    def test_failure_after_the_report_still_mails(self):
        # P9b failed after the email went out: the report never mentioned it.
        self.marker(INVOCATION, unreported_failures=["dotfiles"])
        _, sent = self.notify("homelab-steward.service")
        self.assertIn("homelab-steward.service FAILED", sent)


if __name__ == "__main__":
    unittest.main()
