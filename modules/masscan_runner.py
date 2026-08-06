from pathlib import Path
from typing import Dict, List, Optional

from core.runner import CommandRunner
from utils.file_utils import write_lines


def run_masscan(args, runner: CommandRunner, tool_status: Dict[str, dict], targets: List[str]) -> Optional[Path]:
    if args.mode != "aggressive" or not targets or not tool_status.get("masscan", {}).get("installed"):
        runner.logger.info("跳过 masscan：非 aggressive、未安装或无目标")
        return None
    if args.rate > 10000 and not args.yes:
        runner.logger.warning("跳过 masscan：rate > 10000 需要 --yes")
        return None
    ports = args.ports or ("1-65535" if args.full_port else f"1-{args.top_ports}")
    out = runner.output_dir / "masscan.lst"
    targets_file = runner.output_dir / "masscan_targets.txt"
    write_lines(targets_file, targets)
    cmd = ["masscan", "-iL", str(targets_file), f"-p{ports}", "--rate", str(args.rate), "--open-only", "-oL", str(out)]
    runner.run("masscan", cmd)
    return out

