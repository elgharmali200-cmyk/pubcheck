"""Unit tests for pubcheck scanner and CLI."""

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from pubcheck.cli import main
from pubcheck.scanner import scan_directory


class TestPubcheckScanner(unittest.TestCase):
    def test_clean_repo_returns_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
            (root / "app.py").write_text("print('hello world')\n", encoding="utf-8")

            findings = scan_directory(root)
            self.assertEqual(findings, [])

    def test_missing_oss_files_reports_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.py").write_text("x = 1\n", encoding="utf-8")

            findings = scan_directory(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("OSS001", rule_ids)
            self.assertIn("OSS002", rule_ids)
            self.assertIn("OSS003", rule_ids)

    def test_detects_env_file_and_redacts_secret(self) -> None:
        fake_token = "ghp_" + ("a1B2c3D4" * 4) + "x9Y0"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
            (root / ".env").write_text("DEBUG=false\n", encoding="utf-8")
            (root / "config.py").write_text(
                f'TOKEN = "{fake_token}"\n', encoding="utf-8"
            )

            findings = scan_directory(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("FILE001", rule_ids)
            self.assertIn("SEC002", rule_ids)

            sec_finding = next(f for f in findings if f.rule_id == "SEC002")
            self.assertNotIn(fake_token, sec_finding.snippet or "")
            self.assertIn("...", sec_finding.snippet or "")

    def test_cli_json_and_exit_code(self) -> None:
        fake_key = "AKIA" + "0123456789ABCDEF"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
            (root / "settings.py").write_text(
                f'AWS_KEY = "{fake_key}"\n', encoding="utf-8"
            )

            buf = StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--json"])

            self.assertEqual(code, 1)
            payload = json.loads(buf.getvalue())
            self.assertTrue(any(item["rule_id"] == "SEC001" for item in payload))


if __name__ == "__main__":
    unittest.main()
