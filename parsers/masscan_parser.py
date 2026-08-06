import logging
from pathlib import Path
from typing import List

logger = logging.getLogger("assetscan")


def parse_masscan(path: Path) -> List[dict]:
    if not path or not path.exists():
        return []
    results = []
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "open":
                results.append({"host": parts[3], "port": int(parts[2]), "protocol": parts[1]})
    except Exception as exc:
        logger.warning("masscan 解析失败 %s: %s", path, exc)
    return results

