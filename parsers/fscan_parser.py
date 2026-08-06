import logging
import re
from pathlib import Path
from typing import List

logger = logging.getLogger("assetscan")

OPEN_RE = re.compile(r"(?P<host>\d+\.\d+\.\d+\.\d+):(?P<port>\d+)\s+open(?:\s+(?P<service>\S+))?", re.I)


def parse_fscan(path: Path) -> List[dict]:
    if not path or not path.exists():
        return []
    rows: List[dict] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = OPEN_RE.search(line)
            if m:
                rows.append({"host": m.group("host"), "port": int(m.group("port")), "service": m.group("service") or "", "banner": line.strip()})
    except Exception as exc:
        logger.warning("fscan 解析失败 %s: %s", path, exc)
    return rows

