import time
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from core.fingerprint_engine import aggregate_assets, build_web_targets
from core.risk_engine import RiskEngine
from core.runner import CommandRunner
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
from utils.time_utils import now_str

DEFAULT_WEB_PORTS = [80, 81, 82, 83, 88, 443, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9090, 9200, 9443, 10000]


def _load_web_ports(config_path: Path = Path("config/settings.yaml")) -> List[int]:
    try:
        import yaml
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        ports = data.get("web", {}).get("web_ports", [])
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
        self.runner = CommandRunner(self.output_dir, self.log_dir, args.timeout, args.dry_run, args.verbose)
        self.web_ports = _load_web_ports()

    def run(self) -> Dict[str, Any]:
        started = time.monotonic()
        scan_time = now_str()
        self._enforce_safety()
        self.runner.logger.info("程序启动 target=%s file=%s mode=%s output=%s", self.args.target, self.args.file, self.args.mode, self.output_dir)
        parsed_targets = parse_targets(self.args.target, Path(self.args.file) if self.args.file else None, self.output_dir)
        tool_status = check_tools()
        self.runner.logger.info("工具检测结果: %s", tool_status)
        alive_file = run_alive_probe(self.runner, tool_status, parsed_targets["ips"]) if parsed_targets["ips"] else self.output_dir / "alive_hosts.txt"
        alive_hosts = read_lines(alive_file)
        scan_targets = alive_hosts or parsed_targets["ips"]

        masscan_file = run_masscan(self.args, self.runner, tool_status, scan_targets)
        masscan_rows = parse_masscan(masscan_file) if masscan_file else []
        masscan_ports = ",".join(str(x["port"]) for x in sorted(masscan_rows, key=lambda r: r["port"]))

        nmap_files = run_nmap(self.args, self.runner, tool_status, scan_targets, masscan_ports, masscan_rows)
        nmap_rows: List[dict] = []
        for path in nmap_files:
            nmap_rows.extend(parse_nmap_xml(path))

        web_targets = build_web_targets(parsed_targets, nmap_rows, masscan_rows, self.web_ports)
        web_targets_file = self.output_dir / "web_targets.txt"
        write_lines(web_targets_file, web_targets)

        httpx_file = run_httpx(self.args, self.runner, tool_status, web_targets_file)
        whatweb_file = run_whatweb(self.args, self.runner, tool_status, web_targets_file)
        nuclei_file = run_nuclei(self.args, self.runner, tool_status, web_targets_file)
        fscan_file = run_fscan(self.args, self.runner, tool_status, scan_targets)
        dir_files = run_dirscan(self.args, self.runner, tool_status, web_targets)
        run_custom(self.args, self.runner, self.output_dir / "targets_all.txt", web_targets_file, Path("config/tools.yaml"))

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
        self.runner.logger.info("程序结束 output=%s", self.output_dir)
        return result

    def _enforce_safety(self) -> None:
        if self.args.mode in {"deep", "aggressive"} and not self.args.yes:
            raise SystemExit(f"{self.args.mode} 模式耗时或强度较高，必须添加 --yes 确认授权执行。")
        if self.args.rate > 10000 and not self.args.yes:
            raise SystemExit("rate > 10000 必须添加 --yes。")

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
        }
