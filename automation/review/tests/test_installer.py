import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("review_installer", Path(__file__).resolve().parents[1] / "install.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def test_existing_secret_is_reused_and_private(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(installer, "PRIVATE", Path(folder)):
            calls = []
            first = installer.save_secret("key", lambda: calls.append(1) or "synthetic-key")
            second = installer.save_secret("key", lambda: calls.append(2) or "replacement")
            self.assertEqual((first, second), ("synthetic-key", "synthetic-key"))
            self.assertEqual(calls, [1])
            self.assertEqual((Path(folder) / "key").stat().st_mode & 0o777, 0o600)

    def test_secret_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(installer, "PRIVATE", Path(folder)):
            (Path(folder) / "other").write_text("synthetic")
            (Path(folder) / "key").symlink_to(Path(folder) / "other")
            with self.assertRaises(RuntimeError):
                installer.save_secret("key", lambda: "should-not-be-written")
            self.assertEqual((Path(folder) / "other").read_text(), "synthetic")

    def test_sql_uses_stdin_not_secret_command_arguments(self):
        statement = "SELECT 'synthetic-sensitive-value';"
        with patch.object(installer, "run", return_value="ok") as runner:
            installer.sql(statement)
            args, kwargs = runner.call_args
            self.assertNotIn(statement, args[0])
            self.assertEqual(kwargs["data"], statement)
            self.assertIn("-i", args[0])

    def test_command_error_redacts_secrets(self):
        output = io.StringIO()
        fake = SimpleNamespace(returncode=1, stderr="error with synthetic-secret", stdout="")
        with patch.object(installer, "REDACT", ["synthetic-secret"]), patch.object(installer.subprocess, "run", return_value=fake), contextlib.redirect_stderr(output):
            with self.assertRaises(RuntimeError):
                installer.run(["dummy"], capture=True)
        self.assertNotIn("synthetic-secret", output.getvalue())
        self.assertIn("[redactado]", output.getvalue())


if __name__ == "__main__":
    unittest.main()
