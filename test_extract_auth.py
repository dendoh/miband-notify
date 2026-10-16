"""Standalone extractor tests; use only Python's standard library and fake keys."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from extract_auth import band_candidates, discover_bands, main, write_config


def device_row():
    return {"name": "Test Band", "model": "miwear.watch.m66gl",
            "detail": json.dumps({"mac": "AA:BB:CC:DD:EE:FF", "encrypt_key": "ab" * 16,
                                  "token": "cd" * 16, "phone_id": "not-exported", "sn": "not-exported"})}


class FakeAdb:
    serial = "test-phone"

    def run(self, *args):
        return b"package:com.xiaomi.wearable\n" if args[-1] == "com.xiaomi.wearable" else b""


class ExtractorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="miband-", dir=Path(__file__).parent)
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)

    def test_skips_incomplete_and_malformed_records(self):
        records = [dict(device_row(), detail=value) for value in (None, "", "bad json", "[]", "null", '{"mac": 12}')]
        records.append(device_row())
        configs = band_candidates(records)
        self.assertEqual(len(configs), 1)
        self.assertEqual(configs[0]["auth_key"], "ab" * 16)
        self.assertNotIn("phone_id", configs[0])

    def test_detects_package_and_saves_phone_serial(self):
        with patch("extract_auth.read_device_rows", return_value=[device_row()]) as read:
            configs = discover_bands(FakeAdb())
        self.assertEqual(read.call_args.args[1], "com.xiaomi.wearable")
        self.assertEqual(configs[0]["package"], "com.xiaomi.wearable")
        self.assertEqual(configs[0]["adb_serial"], "test-phone")

    def test_missing_app_has_actionable_error(self):
        class NoApp(FakeAdb):
            def run(self, *args):
                return b""
        with self.assertRaisesRegex(RuntimeError, "Install it and pair"):
            discover_bands(NoApp())

    def test_cli_builds_config_without_printing_secrets(self):
        output = self.folder / "configs" / "band_config.json"
        with patch("extract_auth.Adb", return_value=FakeAdb()):
            with patch("extract_auth.read_device_rows", return_value=[device_row()]):
                console = io.StringIO()
                with redirect_stdout(console):
                    self.assertEqual(main(["--out", str(output)]), 0)
        config = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(config["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(config["auth_key"], "ab" * 16)
        self.assertEqual(config["adb_serial"], "test-phone")
        self.assertNotIn("ab" * 16, console.getvalue())
        self.assertNotIn("cd" * 16, console.getvalue())

    def test_list_does_not_write_config(self):
        output = self.folder / "unused.json"
        with patch("extract_auth.Adb", return_value=FakeAdb()):
            with patch("extract_auth.read_device_rows", return_value=[device_row()]):
                console = io.StringIO()
                with redirect_stdout(console):
                    self.assertEqual(main(["--list", "--out", str(output)]), 0)
        self.assertFalse(output.exists())
        self.assertIn("AA:BB:CC:DD:EE:FF", console.getvalue())
        self.assertNotIn("ab" * 16, console.getvalue())

    def test_failed_write_preserves_existing_config(self):
        output = self.folder / "band_config.json"
        original = '{"unchanged": true}'
        output.write_text(original, encoding="utf-8")
        with patch("extract_auth.os.replace", side_effect=OSError("simulated failure")):
            with self.assertRaises(OSError):
                write_config({"auth_key": "ab" * 16}, output)
        self.assertEqual(output.read_text(encoding="utf-8"), original)
        self.assertEqual(list(self.folder.glob(".band-config-*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
