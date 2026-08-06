from pathlib import Path
from typing import Dict, List, Optional

from core.command_builder import port_spec
from core.runner import CommandRunner
from utils.file_utils import write_lines


def _masscan_ports_by_host(rows: List[dict]) -> Dict[str, str]:
    grouped: Dict[str, set] = {}
    for row in rows or []:
        host = str(row.get("host") or "").strip()
        port = int(row.get("port") or 0)
        if host and port > 0:
            grouped.setdefault(host, set()).add(port)
    return {host: ",".join(str(p) for p in sorted(ports)) for host, ports in grouped.items()}


def run_nmap(args, runner: CommandRunner, tool_status: Dict[str, dict], targets: List[str], ports: Optional[str] = None, masscan_rows: Optional[List[dict]] = None) -> List[Path]:
    if not targets or not tool_status.get("nmap", {}).get("installed"):
        runner.logger.info("跳过 nmap：未安装或无端口扫描目标")
        return []
    targets_file = runner.output_dir / "nmap_targets.txt"
    write_lines(targets_file, targets)
    output_dir = runner.output_dir
    mode = args.mode
    outputs: List[Path] = []
    if mode == "safe":
        out = output_dir / "nmap_safe.xml"
        cmd = ["nmap", "-sS", "-Pn", "--top-ports", "100", "--open", "-oX", str(out), "-iL", str(targets_file)]
    elif mode == "normal":
        out = output_dir / "nmap_normal.xml"
        cmd = ["nmap", "-sS", "-sV", "-Pn"] + port_spec(args, 1000) + ["--open", "-oX", str(out), "-iL", str(targets_file)]
    elif mode == "deep":
        out = output_dir / "nmap_deep.xml"
        cmd = ["nmap", "-sS", "-sV", "-sC", "-Pn", "-p-", "--open", "--min-rate", str(min(args.rate, 1000)), "-oX", str(out), "-iL", str(targets_file)]
    else:
        out = output_dir / "nmap_fast.xml"
        cmd = ["nmap", "-sS", "-Pn", "-p-", "--min-rate", str(min(args.rate, 3000)), "--open", "-oX", str(out), "-iL", str(targets_file)]
    runner.run(f"nmap_{mode}", cmd)
    outputs.append(out)
    if mode == "aggressive":
        host_ports = _masscan_ports_by_host(masscan_rows or [])
        if host_ports:
            for host, host_port_spec in host_ports.items():
                service_out = output_dir / f"nmap_service_{host.replace('.', '_').replace(':', '_')}.xml"
                cmd = ["nmap", "-sV", "-sC"]
                if args.service_deep:
                    cmd += ["-A", "-O"]
                cmd += ["-Pn", "-p", host_port_spec, "--open", "-oX", str(service_out), host]
                runner.run(f"nmap_service_{host}", cmd)
                outputs.append(service_out)
        elif ports:
            service_out = output_dir / ("nmap_deep_service.xml" if args.service_deep else "nmap_service.xml")
            cmd = ["nmap", "-sV", "-sC"]
            if args.service_deep:
                cmd += ["-A", "-O"]
            cmd += ["-Pn", "-p", ports, "--open", "-oX", str(service_out), "-iL", str(targets_file)]
            runner.run("nmap_service", cmd)
            outputs.append(service_out)
    return outputs
