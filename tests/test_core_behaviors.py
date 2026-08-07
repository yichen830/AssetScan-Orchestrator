import tempfile
import sys
import unittest
from argparse import Namespace
from pathlib import Path

from core.orchestrator import _risk_host
from core.risk_engine import RiskEngine
from core.runner import CommandRunner
from core.target_parser import parse_targets
from modules.dirscan_runner import run_dirscan
from modules.custom_runner import _load_simple_tools
from modules.nmap_runner import run_nmap
from modules.nuclei_runner import run_nuclei
from parsers.nuclei_parser import parse_nuclei
from report.text_report import write_text_report


class CoreBehaviorTests(unittest.TestCase):
    def test_parse_targets_deduplicates_and_classifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            source = out / "targets.txt"
            source.write_text(
                "# comment\n192.168.1.10\n192.168.1.0/24\n"
                "http://192.168.1.10:8080\nintranet.local\n192.168.1.10\n",
                encoding="utf-8",
            )
            result = parse_targets(target=None, file_path=source, output_dir=out)

            self.assertEqual(result["all"].count("192.168.1.10"), 1)
            self.assertIn("192.168.1.0/24", result["ips"])
            self.assertIn("http://192.168.1.10:8080", result["web"])
            self.assertIn("intranet.local", result["domains"])
            self.assertTrue((out / "targets_all.txt").exists())

    def test_parse_targets_writes_unknown_targets_for_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            result = parse_targets(target="not a valid target", file_path=None, output_dir=out)

            self.assertEqual(result["unknown"], ["not a valid target"])
            self.assertEqual((out / "targets_unknown.txt").read_text(encoding="utf-8").strip(), "not a valid target")

    def test_risk_engine_flags_exposed_redis(self):
        asset = {
            "ip": "192.168.1.20",
            "open_ports": [
                {"port": 6379, "protocol": "tcp", "state": "open", "service": "redis"}
            ],
            "web_apps": [],
        }
        risks = RiskEngine().evaluate([asset], nuclei_results=[])
        self.assertEqual(risks[0]["name"], "Redis 服务暴露")
        self.assertEqual(risks[0]["level"], "High")

    def test_risk_host_extracts_ip_from_port_suffix(self):
        self.assertEqual(_risk_host("192.168.1.20:6379"), "192.168.1.20")

    def test_risk_host_extracts_ip_from_url(self):
        self.assertEqual(_risk_host("http://192.168.1.10:8080"), "192.168.1.10")

    def test_risk_host_returns_plain_ip(self):
        self.assertEqual(_risk_host("10.0.0.1"), "10.0.0.1")

    def test_risk_matching_does_not_cross_match_similar_ips(self):
        from core.orchestrator import Orchestrator
        assets = [
            {"ip": "192.168.1.1", "open_ports": [], "web_apps": [], "risks": []},
            {"ip": "192.168.1.10", "open_ports": [], "web_apps": [], "risks": []},
        ]
        risks = [
            {"name": "Redis 暴露", "level": "High", "asset": "192.168.1.10:6379", "evidence": "", "description": "", "recommendation": ""},
        ]
        for asset in assets:
            ip = asset.get("ip", "")
            asset["risks"] = [r for r in risks if _risk_host(r.get("asset", "")) == ip]
        self.assertEqual(len(assets[0]["risks"]), 0)
        self.assertEqual(len(assets[1]["risks"]), 1)

    def test_runner_dry_run_writes_audit_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runner = CommandRunner(
                output_dir=base / "output",
                log_dir=base / "logs",
                timeout=5,
                dry_run=True,
                verbose=False,
            )
            result = runner.run("unit", [sys.executable, "-c", "raise SystemExit(7)"])

            self.assertEqual(result.returncode, 0)
            audit = (base / "output" / "commands_audit.txt").read_text(encoding="utf-8")
            self.assertIn("模块：unit", audit)
            self.assertIn("[DRY-RUN]", audit)

    def test_runner_writes_command_output_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runner = CommandRunner(
                output_dir=base / "output",
                log_dir=base / "logs",
                timeout=5,
                dry_run=False,
                verbose=False,
            )

            result = runner.run("unit", [sys.executable, "-c", "import sys; print('hello'); print('warn', file=sys.stderr)"])

            self.assertEqual(result.returncode, 0)
            self.assertTrue(Path(result.stdout_file).exists())
            self.assertTrue(Path(result.stderr_file).exists())
            self.assertEqual(Path(result.stdout_file).read_text(encoding="utf-8").strip(), "hello")
            self.assertEqual(Path(result.stderr_file).read_text(encoding="utf-8").strip(), "warn")
            self.assertEqual(result.stdout, "hello\n")
            self.assertEqual(result.stderr, "warn\n")

    def test_command_result_record_truncates_embedded_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runner = CommandRunner(base / "output", base / "logs", timeout=5, dry_run=False, verbose=False)
            result = runner.run("unit", [sys.executable, "-c", "print('x' * 2000)"])

            record = result.to_record(max_output_chars=50)

            self.assertLessEqual(len(record["stdout"]), 70)
            self.assertTrue(record["stdout_truncated"])
            self.assertTrue(record["stdout_file"].endswith(".stdout"))
            self.assertEqual(record["stderr"], "")

    def test_text_report_shows_no_risks_message_when_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            result = {
                "scan_info": {"scan_time": "2025-01-01", "end_time": "2025-01-01", "target": "test", "mode": "safe"},
                "summary": {"alive_host_count": 0, "open_port_count": 0, "web_service_count": 0,
                            "high_risk_count": 0, "medium_risk_count": 0, "low_risk_count": 0},
                "risks": [],
            }
            path = write_text_report(result, out)
            text = path.read_text(encoding="utf-8")
            self.assertIn("- 无", text)
            self.assertIn("暂无高危风险", text)

    def test_parse_nuclei_reads_jsonl_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nuclei.jsonl"
            path.write_text(
                '{"template-id":"cve-2024-4577","template-path":"http/cves/2024/CVE-2024-4577.yaml",'
                '"info":{"name":"PHP CGI Argument Injection","severity":"critical"},'
                '"type":"http","host":"https://example.test","matched-at":"https://example.test/index.php",'
                '"matcher-name":"body","extracted-results":["PHP Version"]}\n',
                encoding="utf-8",
            )

            rows = parse_nuclei(path)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["template"], "cve-2024-4577")
            self.assertEqual(rows[0]["severity"], "critical")
            self.assertEqual(rows[0]["url"], "https://example.test/index.php")
            self.assertIn("PHP CGI Argument Injection", rows[0]["evidence"])

    def test_nuclei_runner_uses_jsonl_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            web_targets = base / "web_targets.txt"
            web_targets.write_text("https://example.test\n", encoding="utf-8")
            runner = CommandRunner(base / "output", base / "logs", timeout=5, dry_run=True, verbose=False)
            args = Namespace(
                enable_nuclei=True,
                mode="aggressive",
                nuclei_templates="",
                exclude_dangerous=True,
            )

            out = run_nuclei(args, runner, {"nuclei": {"installed": True, "path": "/usr/bin/nuclei"}}, web_targets)

            self.assertEqual(out.name, "nuclei.jsonl")
            command = runner.results[-1].command
            self.assertIn("-jsonl", command)
            self.assertIn("-o", command)
            self.assertIn("nuclei.jsonl", command)

    def test_nuclei_runner_excludes_additional_high_impact_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            web_targets = base / "web_targets.txt"
            web_targets.write_text("https://example.test\n", encoding="utf-8")
            runner = CommandRunner(base / "output", base / "logs", timeout=5, dry_run=True, verbose=False)
            args = Namespace(enable_nuclei=True, mode="normal", nuclei_templates="", exclude_dangerous=True)

            run_nuclei(args, runner, {"nuclei": {"installed": True, "path": "/usr/bin/nuclei"}}, web_targets)

            command = runner.results[-1].command
            self.assertIn("dos,intrusive,destructive,bruteforce,brute,fuzz,dast,oast", command)

    def test_dirscan_respects_max_target_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            wordlist = base / "dirs.txt"
            wordlist.write_text("admin\n", encoding="utf-8")
            runner = CommandRunner(base / "output", base / "logs", timeout=5, dry_run=True, verbose=False)
            args = Namespace(enable_dirscan=True, dir_wordlist=str(wordlist), threads=50, max_dirscan_targets=2)

            outputs = run_dirscan(
                args,
                runner,
                {"feroxbuster": {"installed": True, "path": "/usr/bin/feroxbuster"}},
                ["https://one.test", "https://two.test", "https://three.test"],
            )

            self.assertEqual(len(outputs), 2)
            self.assertEqual(len(runner.results), 2)
            self.assertNotIn("three.test", "\n".join(r.command for r in runner.results))

    def test_aggressive_nmap_service_scan_uses_host_specific_masscan_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runner = CommandRunner(base / "output", base / "logs", timeout=5, dry_run=True, verbose=False)
            args = Namespace(mode="aggressive", service_deep=False, rate=5000, ports=None, full_port=False, top_ports=1000)

            run_nmap(
                args,
                runner,
                {"nmap": {"installed": True, "path": "/usr/bin/nmap"}},
                ["192.168.1.10", "192.168.1.20"],
                masscan_rows=[
                    {"host": "192.168.1.10", "port": 80, "protocol": "tcp"},
                    {"host": "192.168.1.20", "port": 443, "protocol": "tcp"},
                ],
            )

            commands = [r.command for r in runner.results if r.module.startswith("nmap_service")]
            self.assertEqual(len(commands), 2)
            self.assertTrue(any("-p 80" in c and "192.168.1.10" in c and "192.168.1.20" not in c for c in commands))
            self.assertTrue(any("-p 443" in c and "192.168.1.20" in c and "192.168.1.10" not in c for c in commands))

    def test_custom_tools_loader_reads_yaml_root_and_quoted_colons(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "tools.yaml"
            config.write_text(
                "custom_tools:\n"
                "  header_check:\n"
                "    enabled: true\n"
                "    command: \"python3 scripts/check.py --header 'X-Test: value' -f {targets_file}\"\n"
                "    description: \"check quoted colon values\"\n"
                "  disabled_tool:\n"
                "    enabled: false\n"
                "    command: \"echo should-not-run\"\n",
                encoding="utf-8",
            )

            tools = _load_simple_tools(config)

            self.assertIn("header_check", tools)
            self.assertNotIn("custom_tools", tools)
            self.assertEqual(tools["header_check"]["command"], "python3 scripts/check.py --header 'X-Test: value' -f {targets_file}")
            self.assertFalse(tools["disabled_tool"]["enabled"])

    def test_custom_tools_loader_ignores_non_custom_tool_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "tools.yaml"
            config.write_text(
                "metadata:\n"
                "  unsafe_example:\n"
                "    enabled: true\n"
                "    command: \"echo should-not-load\"\n"
                "custom_tools:\n"
                "  safe_example:\n"
                "    enabled: true\n"
                "    command: \"echo {output_dir}\"\n",
                encoding="utf-8",
            )

            tools = _load_simple_tools(config)

            self.assertIn("safe_example", tools)
            self.assertNotIn("unsafe_example", tools)


if __name__ == "__main__":
    unittest.main()
