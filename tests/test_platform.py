import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcpsentry import cli, runtimes, setup


class PlatformTests(unittest.TestCase):
    def main(self, *argv):
        errors = io.StringIO()
        with patch.object(sys, "argv", ["mcpsentry", *argv]), contextlib.redirect_stderr(errors):
            with self.assertRaises(SystemExit) as stopped:
                cli.main()
        return stopped.exception.code, errors.getvalue()

    def test_current_test_platform_is_supported(self):
        self.assertEqual(os.name, "posix")
        self.assertIsNone(runtimes.unsupported_platform())

    def test_windows_is_named_with_an_alternative(self):
        message = runtimes.unsupported_platform("nt")
        self.assertIn("Windows", message)
        self.assertIn("macOS", message)
        self.assertIn("Linux", message)

    def test_commands_refuse_before_touching_state(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(cli, "unsupported_platform", return_value="not supported here"):
            state = Path(directory) / "state"
            for argv in (["demo", "--state-dir", str(state)], ["report", "--state-dir", str(state)], ["setup", "--client", "cursor", "--config", "missing.json"]):
                code, errors = self.main(*argv)
                self.assertEqual(code, 3)
                self.assertIn("not supported here", errors)
                self.assertFalse(state.exists())

    def test_setup_library_refuses_without_reading_configuration(self):
        with patch.object(setup, "unsupported_platform", return_value="not supported here"), patch.object(setup, "load") as load:
            with self.assertRaisesRegex(ValueError, "not supported here"):
                setup.plan("cursor", "missing.json", "state")
            load.assert_not_called()

    def test_version_still_available(self):
        result = subprocess.run([sys.executable, "-m", "mcpsentry", "--version"], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
