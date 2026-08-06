from pathlib import Path
from typing import Dict, Optional

from core.runner import CommandRunner


def run_httpx(args, runner: CommandRunner, tool_status: Dict[str, dict], web_targets_file: Path) -> Optional[Path]:
    if not tool_status.get("httpx", {}).get("installed") or not web_targets_file.exists() or web_targets_file.stat().st_size == 0:
        runner.logger.info("跳过 httpx：未安装或无 Web 目标")
        return None
    deep = args.mode == "aggressive" or args.web_deep
    out = runner.output_dir / ("httpx_deep.json" if deep else "httpx.json")
    cmd = ["httpx", "-l", str(web_targets_file), "-title", "-tech-detect", "-status-code", "-follow-redirects", "-web-server"]
    if deep:
        cmd += ["-cdn", "-ip", "-favicon", "-hash", "mmh3", "-jarm"]
    cmd += ["-json", "-o", str(out)]
    runner.run("httpx", cmd)
    return out

