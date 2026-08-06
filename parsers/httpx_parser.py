import json
import logging
from pathlib import Path
from typing import List
from urllib.parse import urlparse

logger = logging.getLogger("assetscan")


def parse_httpx(path: Path) -> List[dict]:
    if not path or not path.exists() or path.stat().st_size == 0:
        return []
    rows: List[dict] = []
    text = path.read_text(encoding="utf-8", errors="ignore").strip()
    if not text:
        return rows
    candidates = []
    try:
        parsed = json.loads(text)
        candidates = parsed if isinstance(parsed, list) else [parsed]
    except Exception as exc:
        logger.debug("httpx 整体 JSON 解析失败，逐行重试: %s", exc)
        for line in text.splitlines():
            try:
                candidates.append(json.loads(line))
            except Exception:
                continue
    for item in candidates:
        url = item.get("url") or item.get("input") or ""
        parsed = urlparse(url)
        rows.append({
            "url": url,
            "host": item.get("host") or parsed.hostname or "",
            "port": item.get("port") or parsed.port or (443 if parsed.scheme == "https" else 80),
            "status_code": item.get("status_code") or item.get("status-code"),
            "title": item.get("title", ""),
            "webserver": item.get("webserver") or item.get("server") or "",
            "tech": item.get("tech") or item.get("technologies") or [],
            "cdn": item.get("cdn", ""),
            "ip": item.get("ip", ""),
            "favicon_hash": item.get("favicon_hash") or item.get("favicon-mmh3") or "",
            "jarm": item.get("jarm", ""),
        })
    return rows

