import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from core.orchestrator import Orchestrator
from core.scan_state import target_fingerprint
from main import build_parser


def _args(output: Path, **overrides):
    values = {
        "target": "192.168.1.10",
        "file": None,
        "output": str(output),
        "mode": "safe",
        "dry_run": False,
        "verbose": False,
        "yes": False,
        "timeout": 5,
        "threads": 50,
        "ports": None,
        "full_port": False,
        "top_ports": 1000,
        "rate": 5000,
        "enable_nuclei": False,
        "enable_fscan": False,
        "enable_dirscan": False,
        "enable_custom": False,
        "service_deep": False,
        "web_deep": False,
        "exclude_dangerous": True,
        "nuclei_templates": None,
        "dir_wordlist": "wordlists/small_dirs.txt",
        "max_dirscan_targets": 25,
        "batch_size": 256,
        "resume": False,
        "force_module": "",
        "reset_state": False,
    }
    values.update(overrides)
    return Namespace(**values)


class ResumeCliTests(unittest.TestCase):
    def test_scan_state_skips_successful_module_when_outputs_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            out.mkdir()
            nmap_out = out / "nmap_safe.xml"
            nmap_out.write_text("<nmaprun></nmaprun>", encoding="utf-8")
            (out / "scan_state.json").write_text(
                json.dumps(
                    {
                        "scan_id": "unit",
                        "target_fingerprint": target_fingerprint(["192.168.1.10"]),
                        "mode": "safe",
                        "modules": {
                            "nmap": {
                                "status": "success",
                                "output_files": [str(nmap_out)],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            args = _args(out, resume=True)

            with patch("core.orchestrator.check_tools", return_value={"nmap": {"installed": True}}), \
                 patch("core.orchestrator.run_alive_probe", return_value=out / "alive_hosts.txt"), \
                 patch("core.orchestrator.run_nmap") as run_nmap, \
                 patch("core.orchestrator.run_httpx", return_value=None), \
                 patch("core.orchestrator.run_whatweb", return_value=None), \
                 patch("core.orchestrator.run_nuclei", return_value=None), \
                 patch("core.orchestrator.run_fscan", return_value=None), \
                 patch("core.orchestrator.run_dirscan", return_value=[]), \
                 patch("core.orchestrator.run_custom", return_value=None):
                (out / "alive_hosts.txt").write_text("192.168.1.10\n", encoding="utf-8")
                result = Orchestrator(args).run()

            run_nmap.assert_not_called()
            self.assertEqual(result["scan_state"]["modules"]["nmap"]["status"], "skipped")

    def test_force_module_reruns_successful_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            out.mkdir()
            nmap_out = out / "nmap_safe.xml"
            nmap_out.write_text("<nmaprun></nmaprun>", encoding="utf-8")
            (out / "scan_state.json").write_text(
                json.dumps({"modules": {"nmap": {"status": "success", "output_files": [str(nmap_out)]}}}),
                encoding="utf-8",
            )
            args = _args(out, resume=True, force_module="nmap")

            with patch("core.orchestrator.check_tools", return_value={"nmap": {"installed": True}}), \
                 patch("core.orchestrator.run_alive_probe", return_value=out / "alive_hosts.txt"), \
                 patch("core.orchestrator.run_nmap", return_value=[nmap_out]) as run_nmap, \
                 patch("core.orchestrator.run_httpx", return_value=None), \
                 patch("core.orchestrator.run_whatweb", return_value=None), \
                 patch("core.orchestrator.run_nuclei", return_value=None), \
                 patch("core.orchestrator.run_fscan", return_value=None), \
                 patch("core.orchestrator.run_dirscan", return_value=[]), \
                 patch("core.orchestrator.run_custom", return_value=None):
                (out / "alive_hosts.txt").write_text("192.168.1.10\n", encoding="utf-8")
                Orchestrator(args).run()

            run_nmap.assert_called_once()

    def test_corrupt_scan_state_is_backed_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            out.mkdir()
            state = out / "scan_state.json"
            state.write_text("{not-json", encoding="utf-8")
            args = _args(out)

            with patch("core.orchestrator.check_tools", return_value={}), \
                 patch("core.orchestrator.run_alive_probe", return_value=out / "alive_hosts.txt"), \
                 patch("core.orchestrator.run_nmap", return_value=[]), \
                 patch("core.orchestrator.run_httpx", return_value=None), \
                 patch("core.orchestrator.run_whatweb", return_value=None), \
                 patch("core.orchestrator.run_nuclei", return_value=None), \
                 patch("core.orchestrator.run_fscan", return_value=None), \
                 patch("core.orchestrator.run_dirscan", return_value=[]), \
                 patch("core.orchestrator.run_custom", return_value=None):
                (out / "alive_hosts.txt").write_text("192.168.1.10\n", encoding="utf-8")
                Orchestrator(args).run()

            self.assertTrue((out / "scan_state.corrupt.json").exists())

    def test_resume_does_not_skip_when_target_fingerprint_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            out.mkdir()
            nmap_out = out / "nmap_safe.xml"
            nmap_out.write_text("<nmaprun></nmaprun>", encoding="utf-8")
            (out / "scan_state.json").write_text(
                json.dumps(
                    {
                        "target_fingerprint": target_fingerprint(["192.168.1.99"]),
                        "mode": "safe",
                        "modules": {"nmap": {"status": "success", "output_files": [str(nmap_out)]}},
                    }
                ),
                encoding="utf-8",
            )
            args = _args(out, resume=True)

            with patch("core.orchestrator.check_tools", return_value={"nmap": {"installed": True}}), \
                 patch("core.orchestrator.run_alive_probe", return_value=out / "alive_hosts.txt"), \
                 patch("core.orchestrator.run_nmap", return_value=[nmap_out]) as run_nmap, \
                 patch("core.orchestrator.run_httpx", return_value=None), \
                 patch("core.orchestrator.run_whatweb", return_value=None), \
                 patch("core.orchestrator.run_nuclei", return_value=None), \
                 patch("core.orchestrator.run_fscan", return_value=None), \
                 patch("core.orchestrator.run_dirscan", return_value=[]), \
                 patch("core.orchestrator.run_custom", return_value=None):
                (out / "alive_hosts.txt").write_text("192.168.1.10\n", encoding="utf-8")
                Orchestrator(args).run()

            run_nmap.assert_called_once()

    def test_parser_accepts_resume_cli_flags(self):
        parser = build_parser()

        args = parser.parse_args([
            "-t",
            "192.168.1.10",
            "--resume",
            "--force-module",
            "nmap,httpx",
            "--reset-state",
        ])

        self.assertTrue(args.resume)
        self.assertEqual(args.force_module, "nmap,httpx")
        self.assertTrue(args.reset_state)

    def test_pyproject_exposes_assetscan_console_script(self):
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"

        text = pyproject.read_text(encoding="utf-8")

        self.assertIn("[project.scripts]", text)
        self.assertIn('assetscan = "main:main"', text)


if __name__ == "__main__":
    unittest.main()
