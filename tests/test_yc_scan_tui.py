import io
import contextlib
import unittest
from pathlib import Path

from yc_scan_tui import FIELDS, TuiConfig, build_cli_argv, build_tui_parser


class YcScanTuiTests(unittest.TestCase):
    def test_build_cli_argv_uses_target_and_selected_options(self):
        config = TuiConfig(
            target="192.168.1.10",
            target_file="",
            mode="aggressive",
            output="output/yc-scan",
            ports="80,443,8080",
            dry_run=True,
            yes=True,
            enable_nuclei=True,
            nuclei_templates="/root/nuclei-templates",
            enable_dirscan=True,
            resume=True,
        )

        argv = build_cli_argv(config)

        self.assertEqual(argv[:4], ["-t", "192.168.1.10", "-o", "output/yc-scan"])
        self.assertIn("--mode", argv)
        self.assertIn("aggressive", argv)
        self.assertIn("--dry-run", argv)
        self.assertIn("--yes", argv)
        self.assertIn("--enable-nuclei", argv)
        self.assertIn("--nuclei-templates", argv)
        self.assertIn("/root/nuclei-templates", argv)
        self.assertIn("--enable-dirscan", argv)
        self.assertIn("--resume", argv)
        self.assertIn("-p", argv)
        self.assertIn("80,443,8080", argv)

    def test_build_cli_argv_prefers_target_file_when_present(self):
        config = TuiConfig(target="192.168.1.10", target_file="examples/targets.txt")

        argv = build_cli_argv(config)

        self.assertIn("-f", argv)
        self.assertIn("examples/targets.txt", argv)
        self.assertNotIn("-t", argv)
        self.assertNotIn("192.168.1.10", argv)

    def test_build_cli_argv_rejects_empty_target_and_file(self):
        with self.assertRaises(ValueError) as ctx:
            build_cli_argv(TuiConfig(target="", target_file=""))
        self.assertIn("Target", str(ctx.exception))
        self.assertIn("目标", str(ctx.exception))

    def test_tui_labels_are_bilingual(self):
        labels = [field.label for field in FIELDS]

        self.assertIn("目标 Target", labels)
        self.assertIn("模式 Mode", labels)
        self.assertIn("输出 Output", labels)
        self.assertIn("预演 Dry run", labels)

    def test_tui_help_is_bilingual(self):
        parser = build_tui_parser()
        stream = io.StringIO()

        with contextlib.redirect_stdout(stream), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["--help"])

        self.assertEqual(ctx.exception.code, 0)
        help_text = stream.getvalue()
        self.assertIn("YC SCAN terminal interface", help_text)
        self.assertIn("终端界面", help_text)

    def test_pyproject_exposes_yc_scan_console_scripts(self):
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"

        text = pyproject.read_text(encoding="utf-8")

        self.assertIn('yc-scan = "yc_scan_tui:main"', text)
        self.assertIn('ycscan = "yc_scan_tui:main"', text)


if __name__ == "__main__":
    unittest.main()
