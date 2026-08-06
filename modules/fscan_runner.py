from pathlib import Path
from typing import Dict, List, Optional

from core.runner import CommandRunner
from utils.file_utils import write_lines


def run_fscan(args, runner: CommandRunner, tool_status: Dict[str, dict], targets: List[str]) -> Optional[Path]:
    if not args.enable_fscan or not targets:
        return None
    if not tool_status.get("fscan", {}).get("installed"):
        runner.logger.info("跳过 fscan：未安装")
        return None
    out = runner.output_dir / "fscan.txt"
    targets_file = runner.output_dir / "fscan_targets.txt"
    write_lines(targets_file, targets)
    # 不同 fscan 版本的安全参数可能存在差异；如本地版本不支持 -nopoc/-nobr，请手动按等效安全参数调整。
    cmd = ["fscan", "-f", str(targets_file), "-nopoc", "-nobr", "-o", str(out)]
    runner.run("fscan_safe", cmd)
    return out

