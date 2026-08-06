import json
import logging
from pathlib import Path
from typing import List

logger = logging.getLogger("assetscan")


def parse_whatweb(path: Path) -> List[dict]:
    if not path or not path.exists() or path.stat().st_size == 0:
        return []
    rows: List[dict] = []
    text = path.read_text(encoding="utf-8", errors="ignore").strip()
    candidates = []
    try:
        parsed = json.loads(text)
        candidates = parsed if isinstance(parsed, list) else [parsed]
    except Exception as exc:
        logger.debug("whatweb 整体 JSON 解析失败，逐行重试: %s", exc)
        for line in text.splitlines():
            try:
                candidates.append(json.loads(line))
            except Exception:
                continue
    for item in candidates:
        plugins = item.get("plugins", {})
        rows.append({
            "url": item.get("target") or item.get("url") or "",
            "plugins": list(plugins.keys()) if isinstance(plugins, dict) else plugins,
            "server": _plugin_value(plugins, "HTTPServer"),
            "title": _plugin_value(plugins, "Title"),
            "country": _plugin_value(plugins, "Country"),
            "ip": _plugin_value(plugins, "IP"),
        })
    return rows


def _plugin_value(plugins, key):
    if not isinstance(plugins, dict) or key not in plugins:
        return ""
    value = plugins[key]
    if isinstance(value, dict):
        values = value.get("string") or value.get("module") or []
        return ", ".join(values) if isinstance(values, list) else str(values)
    return str(value)

