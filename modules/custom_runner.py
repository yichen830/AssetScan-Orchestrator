import shlex
from pathlib import Path
from typing import Dict, List

from core.runner import CommandRunner


def _parse_scalar(value: str):
    raw = value.strip()
    if raw in {"true", "True"}:
        return True
    if raw in {"false", "False"}:
        return False
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        return raw[1:-1]
    return raw


def _load_simple_yaml_fallback(text: str) -> Dict[str, dict]:
    tools: Dict[str, dict] = {}
    in_custom_tools = False
    current_name = ""
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0:
            in_custom_tools = stripped == "custom_tools:"
            current_name = ""
            continue
        if not in_custom_tools:
            continue
        if indent == 2 and stripped.endswith(":"):
            current_name = stripped[:-1].strip()
            tools[current_name] = {}
            continue
        if indent >= 4 and current_name and ":" in stripped:
            key, value = stripped.split(":", 1)
            tools[current_name][key.strip()] = _parse_scalar(value)
    return tools


def _load_simple_tools(path: Path) -> Dict[str, dict]:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8", errors="ignore")
    try:
        import yaml
        data = yaml.safe_load(text) or {}
    except Exception:
        data = {"custom_tools": _load_simple_yaml_fallback(text)}
    raw_tools = data.get("custom_tools", {}) if isinstance(data, dict) else {}
    if not isinstance(raw_tools, dict):
        return {}
    tools: Dict[str, dict] = {}
    for name, item in raw_tools.items():
        if isinstance(name, str) and isinstance(item, dict):
            tools[name] = dict(item)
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
