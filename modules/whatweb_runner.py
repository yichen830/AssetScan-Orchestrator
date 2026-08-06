from pathlib import Path
from typing import Dict, Optional

from core.runner import CommandRunner


def run_whatweb(args, runner: CommandRunner, tool_status: Dict[str, dict], web_targets_file: Path) -> Optional[Path]:
    if not tool_status.get("whatweb", {}).get("installed") or not web_targets_file.exists() or web_targets_file.stat().st_size == 0:
        runner.logger.info("跳过 whatweb：未安装或无 Web 目标")
        return None
    deep = args.mode == "aggressive" or args.web_deep
    out = runner.output_dir / ("whatweb_deep.json" if deep else "whatweb.json")
    cmd = ["whatweb"]
    if deep:
        cmd += ["-a", "3"]
    cmd += ["-i", str(web_targets_file), "--log-json", str(out)]
    runner.run("whatweb", cmd)
    return out

