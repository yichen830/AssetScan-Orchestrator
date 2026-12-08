import time
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from core.fingerprint_engine import aggregate_assets, build_web_targets
from core.risk_engine import RiskEngine
from core.runner import CommandRunner
from core.scan_state import ScanState
from core.target_parser import parse_targets
from core.tool_check import check_tools
from modules.custom_runner import run_custom
from modules.dirscan_runner import run_dirscan
from modules.fping_runner import run_alive_probe
from modules.fscan_runner import run_fscan
from modules.httpx_runner import run_httpx
from modules.masscan_runner import run_masscan
from modules.nmap_runner import run_nmap
from modules.nuclei_runner import run_nuclei
from modules.whatweb_runner import run_whatweb
from parsers.dirscan_parser import parse_dirscan
from parsers.fscan_parser import parse_fscan
from parsers.httpx_parser import parse_httpx
from parsers.masscan_parser import parse_masscan
from parsers.nmap_parser import parse_nmap_xml
from parsers.nuclei_parser import parse_nuclei
from parsers.whatweb_parser import parse_whatweb
from report.html_report import write_html_report
from report.json_report import write_json_report
from report.text_report import write_text_report
from utils.file_utils import ensure_dir, read_lines, write_lines
from utils.paths import resource_path
from utils.settings import load_settings, setting_int
from utils.time_utils import now_str

DEFAULT_WEB_PORTS = [80, 81, 82, 83, 88, 443, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9090, 9200, 9443, 10000]

# mode -> settings key that decides whether --yes is mandatory for that mode
CONFIRMATION_FLAGS = {"deep": "require_yes_for_deep", "aggressive": "require_yes_for_aggressive"}


def _load_web_ports(settings: Dict[str, Any]) -> List[int]:
    try:
        ports = settings.get("web", {}).get("web_ports", []) or []
        return [int(p) for p in ports] if ports else DEFAULT_WEB_PORTS
    except Exception:
        return DEFAULT_WEB_PORTS


def _risk_host(risk_asset: str) -> str:
    value = str(risk_asset)
    if "://" in value:
        return urlparse(value).hostname or value
    if ":" in value:
        return value.rsplit(":", 1)[0]
    return value


class Orchestrator:
    def __init__(self, args):
        self.args = args
        self.output_dir = ensure_dir(Path(args.output))
        self.log_dir = ensure_dir(Path("logs"))
        self.settings = load_settings()
        self.web_ports = _load_web_ports(self.settings)
        self.runner = CommandRunner(self.output_dir, self.log_dir, args.timeout, args.dry_run, args.verbose)
        self.state = ScanState(self.output_dir, reset=getattr(args, "reset_state", False))
        self.force_modules = {
            item.strip()
            for item in str(getattr(args, "force_module", "") or "").split(",")
            if item.strip()
        }

    def run(self) -> Dict[str, Any]:
        started = time.monotonic()
        scan_time = now_str()
        self._enforce_safety()
        self.runner.logger.info("程序启动 target=%s file=%s mode=%s output=%s", self.args.target, self.args.file, self.args.mode, self.output_dir)
        parsed_targets = parse_targets(self.args.target, Path(self.args.file) if self.args.file else None, self.output_dir)
        self.state.configure(parsed_targets.get("all", []), self.args.mode)
        tool_status = check_tools()
        self.runner.logger.info("工具检测结果: %s", tool_status)
        alive_file = self._run_stateful(
            "alive_probe",
            lambda: run_alive_probe(self.runner, tool_status, parsed_targets["ips"]),
            kind="path",
        ) if parsed_targets["ips"] else self.output_dir / "alive_hosts.txt"
        alive_hosts = read_lines(alive_file)
        scan_targets = alive_hosts or parsed_targets["ips"]

        masscan_file = self._run_stateful("masscan", lambda: run_masscan(self.args, self.runner, tool_status, scan_targets), kind="optional_path")
        masscan_rows = parse_masscan(masscan_file) if masscan_file else []
        masscan_ports = ",".join(str(x["port"]) for x in sorted(masscan_rows, key=lambda r: r["port"]))

        nmap_files = self._run_stateful("nmap", lambda: run_nmap(self.args, self.runner, tool_status, scan_targets, masscan_ports, masscan_rows), kind="paths")
        nmap_rows: List[dict] = []
        for path in nmap_files:
            nmap_rows.extend(parse_nmap_xml(path))

        web_targets = build_web_targets(parsed_targets, nmap_rows, masscan_rows, self.web_ports)
        web_targets_file = self.output_dir / "web_targets.txt"
        write_lines(web_targets_file, web_targets)

        httpx_file = self._run_stateful("httpx", lambda: run_httpx(self.args, self.runner, tool_status, web_targets_file), kind="optional_path")
        whatweb_file = self._run_stateful("whatweb", lambda: run_whatweb(self.args, self.runner, tool_status, web_targets_file), kind="optional_path")
        nuclei_file = self._run_stateful("nuclei", lambda: run_nuclei(self.args, self.runner, tool_status, web_targets_file), kind="optional_path")
        fscan_file = self._run_stateful("fscan", lambda: run_fscan(self.args, self.runner, tool_status, scan_targets), kind="optional_path")
        dir_files = self._run_stateful("dirscan", lambda: run_dirscan(self.args, self.runner, tool_status, web_targets), kind="paths")
        self._run_stateful("custom", lambda: run_custom(self.args, self.runner, self.output_dir / "targets_all.txt", web_targets_file, resource_path("config", "tools.yaml")), kind="none")

        httpx_rows = parse_httpx(httpx_file) if httpx_file else []
        whatweb_rows = parse_whatweb(whatweb_file) if whatweb_file else []
        nuclei_rows = parse_nuclei(nuclei_file) if nuclei_file else []
        fscan_rows = parse_fscan(fscan_file) if fscan_file else []
        dir_rows = parse_dirscan(dir_files)
        assets = aggregate_assets(nmap_rows, httpx_rows, whatweb_rows, nuclei_rows, fscan_rows, dir_rows)
        risks = RiskEngine().evaluate(assets, nuclei_rows)
        for asset in assets:
            ip = asset.get("ip", "")
            asset["risks"] = [r for r in risks if _risk_host(r.get("asset", "")) == ip]

        result = self._build_result(scan_time, started, parsed_targets, tool_status, assets, risks)
        write_json_report(result, self.output_dir)
        write_text_report(result, self.output_dir)
        write_html_report(result, self.output_dir)
        self.state.mark_finished("reports", [self.output_dir / "result.json", self.output_dir / "summary.txt", self.output_dir / "report.html"], [], getattr(self.args, "dry_run", False))
        result["scan_state"] = self.state.to_dict()
        write_json_report(result, self.output_dir)
        self.runner.logger.info("程序结束 output=%s", self.output_dir)
        return result

    def _run_stateful(self, module: str, callback, kind: str):
        resume = bool(getattr(self.args, "resume", False))
        if self.state.should_skip(module, resume, self.force_modules):
            self.runner.logger.info("断点续扫跳过模块 [%s]", module)
            self.state.mark_skipped(module)
            return self._restore_stateful_result(module, kind)
        before = len(self.runner.results)
        self.state.mark_running(module)
        result = callback()
        command_results = self.runner.results[before:]
        output_files = self._normalize_output_files(result)
        self.state.mark_finished(module, output_files, command_results, getattr(self.args, "dry_run", False))
        return result

    def _restore_stateful_result(self, module: str, kind: str):
        files = self.state.output_files(module)
        if kind == "paths":
            return files
        if kind == "path":
            return files[0] if files else self.output_dir / "alive_hosts.txt"
        if kind == "optional_path":
            return files[0] if files else None
        return None

    @staticmethod
    def _normalize_output_files(result) -> List[Path]:
        if result is None:
            return []
        if isinstance(result, Path):
            return [result]
        if isinstance(result, list):
            return [path for path in result if isinstance(path, Path)]
        return []

    def _enforce_safety(self) -> None:
        safety = self.settings.get("safety", {})
        confirmation_required = {
            mode for mode, flag in CONFIRMATION_FLAGS.items() if safety.get(flag, True)
        }
        if self.args.mode in confirmation_required and not self.args.yes:
            raise SystemExit(f"{self.args.mode} 模式耗时或强度较高，必须添加 --yes 确认授权执行。")
        max_rate = setting_int(self.settings, "safety", "max_rate_without_yes", 10000)
        if self.args.rate > max_rate and not self.args.yes:
            raise SystemExit(f"rate > {max_rate} 必须添加 --yes。")

    def _build_result(self, scan_time, started, parsed_targets, tool_status, assets, risks):
        counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for risk in risks:
            counts[risk.get("level", "Info")] = counts.get(risk.get("level", "Info"), 0) + 1
        open_count = sum(len(a.get("open_ports", [])) for a in assets)
        web_count = sum(len(a.get("web_apps", [])) for a in assets)
        return {
            "scan_info": {
                "scan_time": scan_time,
                "end_time": now_str(),
                "duration": f"{time.monotonic() - started:.1f}s",
                "target": self.args.target or self.args.file or "",
                "mode": self.args.mode,
                "output_dir": str(self.output_dir),
            },
            "tool_status": tool_status,
            "summary": {
                "target_count": len(parsed_targets.get("all", [])),
                "alive_host_count": len(assets) or len(read_lines(self.output_dir / "alive_hosts.txt")),
                "open_port_count": open_count,
                "web_service_count": web_count,
                "high_risk_count": counts.get("High", 0),
                "medium_risk_count": counts.get("Medium", 0),
                "low_risk_count": counts.get("Low", 0),
                "info_count": counts.get("Info", 0),
            },
            "assets": assets,
            "risks": risks,
            "commands": [r.to_record() for r in self.runner.results],
            "scan_state": self.state.to_dict(),
        }
