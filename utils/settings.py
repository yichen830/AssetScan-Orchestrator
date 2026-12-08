"""Load config/settings.yaml on top of built-in defaults so the CLI also works without PyYAML."""
from typing import Any, Dict

from utils.paths import resource_path

DEFAULTS: Dict[str, Dict[str, Any]] = {
    "scan": {
        "default_mode": "safe",
        "default_timeout": 1800,
        "default_threads": 50,
        "default_rate": 5000,
        "batch_size": 256,
    },
    "safety": {
        "require_yes_for_deep": True,
        "require_yes_for_aggressive": True,
        "max_rate_without_yes": 10000,
        "exclude_dangerous_templates": True,
    },
    "web": {"web_ports": []},
}


def load_settings() -> Dict[str, Dict[str, Any]]:
    settings: Dict[str, Dict[str, Any]] = {section: dict(values) for section, values in DEFAULTS.items()}
    path = resource_path("config", "settings.yaml")
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return settings
    if not isinstance(data, dict):
        return settings
    for section, values in data.items():
        if isinstance(values, dict) and isinstance(settings.get(section), dict):
            settings[section].update(values)
        else:
            settings[section] = values
    return settings


def _value(settings: Dict[str, Dict[str, Any]], section: str, key: str, fallback: Any) -> Any:
    values = settings.get(section)
    if not isinstance(values, dict) or key not in values or values[key] is None:
        return fallback
    return values[key]


def setting_int(settings: Dict[str, Dict[str, Any]], section: str, key: str, fallback: int) -> int:
    try:
        return int(_value(settings, section, key, fallback))
    except (TypeError, ValueError):
        return fallback


def setting_str(settings: Dict[str, Dict[str, Any]], section: str, key: str, fallback: str) -> str:
    return str(_value(settings, section, key, fallback))
