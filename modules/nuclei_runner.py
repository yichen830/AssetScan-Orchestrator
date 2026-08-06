from pathlib import Path
from typing import Dict, Optional

from core.runner import CommandRunner

DANGEROUS_TAGS = "dos,intrusive,destructive,bruteforce,brute,fuzz,dast,oast"


def run_nuclei(args, runner: CommandRunner, tool_status: Dict[str, dict], web_targets_file: Path) -> Optional[Path]:
    if not args.enable_nuclei or args.mode == "safe":
        return None
    if not tool_status.get("nuclei", {}).get("installed") or not web_targets_file.exists() or web_targets_file.stat().st_size == 0:
        runner.logger.info("跳过 nuclei：未安装、safe 模式或无 Web 目标")
        return None
    templates = Path(args.nuclei_templates.strip()).expanduser() if args.nuclei_templates and args.nuclei_templates.strip() else None
    if templates and not templates.exists():
        runner.logger.warning("跳过 nuclei：模板目录不存在 %s", templates)
        return None
    severities = {"normal": "low,medium", "deep": "low,medium,high", "aggressive": "low,medium,high,critical"}.get(args.mode, "low,medium")
    out = runner.output_dir / "nuclei.jsonl"
    cmd = ["nuclei", "-l", str(web_targets_file), "-severity", severities, "-jsonl", "-o", str(out)]
    if getattr(args, "exclude_dangerous", True):
        cmd += ["-exclude-tags", DANGEROUS_TAGS]
    if templates:
        cmd += ["-templates", str(templates)]
    runner.run("nuclei", cmd)
    return out
