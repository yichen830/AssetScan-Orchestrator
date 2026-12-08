import os
import tempfile
import unittest
from pathlib import Path

from utils.paths import CONFIG_DIR, PACKAGE_ROOT, WORDLIST_DIR, resolve_wordlist, resource_path
from utils.settings import load_settings, setting_int


class ResourcePathTests(unittest.TestCase):
    def test_bundled_config_and_wordlist_are_found(self):
        self.assertTrue((CONFIG_DIR / "settings.yaml").exists())
        self.assertTrue((WORDLIST_DIR / "small_dirs.txt").exists())
        self.assertTrue(resource_path("config", "settings.yaml").exists())
        self.assertTrue(resource_path("config", "tools.yaml").exists())

    def test_missing_resource_points_into_package_root(self):
        self.assertFalse(resource_path("config", "does-not-exist.yaml").exists())

    def test_default_wordlist_resolves_when_cwd_is_elsewhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                resolved = resolve_wordlist("wordlists/small_dirs.txt")
            finally:
                os.chdir(previous)
        self.assertEqual(resolved.resolve(), (WORDLIST_DIR / "small_dirs.txt").resolve())

    def test_default_wordlist_resolves_from_repository_root(self):
        previous = Path.cwd()
        try:
            os.chdir(PACKAGE_ROOT)
            resolved = resolve_wordlist("wordlists/small_dirs.txt")
        finally:
            os.chdir(previous)
        self.assertEqual(resolved.resolve(), (WORDLIST_DIR / "small_dirs.txt").resolve())

    def test_explicit_absolute_wordlist_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom = Path(tmp) / "dirs.txt"
            custom.write_text("admin\n", encoding="utf-8")
            self.assertEqual(resolve_wordlist(str(custom)), custom)

    def test_empty_value_falls_back_to_bundled_default(self):
        self.assertEqual(resolve_wordlist(None).resolve(), (WORDLIST_DIR / "small_dirs.txt").resolve())

    def test_missing_wordlist_returns_none(self):
        self.assertIsNone(resolve_wordlist("does-not-exist.txt"))


class SettingsTests(unittest.TestCase):
    def test_settings_expose_safety_thresholds_and_scan_defaults(self):
        settings = load_settings()
        self.assertIn("safety", settings)
        self.assertIn("scan", settings)
        self.assertGreater(setting_int(settings, "safety", "max_rate_without_yes", 0), 0)
        self.assertGreater(setting_int(settings, "scan", "default_timeout", 0), 0)

    def test_setting_int_falls_back_on_bad_values(self):
        settings = {"scan": {"default_timeout": "not-a-number", "default_threads": None}}
        self.assertEqual(setting_int(settings, "scan", "default_timeout", 1800), 1800)
        self.assertEqual(setting_int(settings, "scan", "default_threads", 50), 50)
        self.assertEqual(setting_int(settings, "missing", "default_threads", 50), 50)


if __name__ == "__main__":
    unittest.main()
