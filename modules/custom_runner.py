import shlex
from pathlib import Path
from typing import Dict, List

from core.runner import CommandRunner


def _load_simple_tools(path: Path) -> Dict[str, dict]:
    if not path.exists():
        return {}
    tools: Dict[str, dict] = {}
    current = None
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.rstrip()
        if line.startswith("  ") and line.strip().endswith(":"):
            current = line.strip()[:-1]
            tools[current] = {}
        elif current and ":" in line:
            key, value = line.strip().split(":", 1)
            value = value.strip().strip('"').strip("'")
            if value.lower() in {"true", "false"}:
                tools[current][key] = value.lower() == "true"
            else:
                tools[current][key] = value
    return tools


def _safe_substitute(template: str, variables: Dict[str, str]) -> str:
    result = template
    for k, v in variables.items():
        result = result.replace("{" + k + "}", v)
    return result


def run_custom(args, runner: CommandRunner, targets_file: Path, web_targets_file: Path, config_path: Path) -> List[str]:
    if not args.enable_custom:
        return []
    executed: List[str] = []
    variables = {
        "targets_file": str(targets_file),
        "web_targets_file": str(web_targets_file),
        "output_dir": str(runner.output_dir),
        "log_dir": str(runner.log_dir),
    }
    for name, item in _load_simple_tools(config_path).items():
        if not item.get("enabled") or not item.get("command"):
            continue
        command = _safe_substitute(item["command"], variables)
        print(f"[custom] {name}: {command}")
        try:
            cmd_parts = shlex.split(command)
        except ValueError as exc:
            runner.logger.warning("custom_%s: 命令格式错误: %s", name, exc)
            continue
        runner.run(f"custom_{name}", cmd_parts)
        executed.append(name)
    return executed
