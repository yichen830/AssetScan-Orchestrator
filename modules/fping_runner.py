from pathlib import Path
from typing import Dict, List

from core.target_parser import classify_target
from core.runner import CommandRunner
from utils.file_utils import write_lines


def run_alive_probe(runner: CommandRunner, tool_status: Dict[str, dict], targets: List[str]) -> Path:
    out = runner.output_dir / "alive_hosts.txt"
    single_ips = [t for t in targets if classify_target(t) == "ip" and "/" not in t]
    cidrs = [t for t in targets if classify_target(t) == "ip" and "/" in t]
    alive = list(single_ips)
    if cidrs and tool_status.get("fping", {}).get("installed"):
        tmp = runner.output_dir / "alive_fping.txt"
        for cidr in cidrs:
            result = runner.run("fping_alive", ["fping", "-a", "-g", cidr])
            if result.stdout:
                alive.extend([line.strip() for line in result.stdout.splitlines() if line.strip()])
        write_lines(tmp, alive)
    elif cidrs and tool_status.get("nmap", {}).get("installed"):
        for i, cidr in enumerate(cidrs):
            gnmap = runner.output_dir / f"alive_{i}.gnmap"
            runner.run("nmap_alive", ["nmap", "-sn", cidr, "-oG", str(gnmap)])
            if gnmap.exists():
                for line in gnmap.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if "Status: Up" in line:
                        parts = line.split()
                        if len(parts) > 1:
                            alive.append(parts[1])
    elif cidrs:
        runner.logger.info("跳过存活探测：fping/nmap 不可用，CIDR 直接进入端口扫描")
        alive.extend(cidrs)
    write_lines(out, sorted(set(alive or targets)))
    return out

