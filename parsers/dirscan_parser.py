import logging
import re
from pathlib import Path
from typing import Iterable, List

logger = logging.getLogger("assetscan")

LINE_RE = re.compile(r"(?P<status>\d{3}).*(?P<url>https?://\S+)", re.I)


def parse_dirscan(paths: Iterable[Path]) -> List[dict]:
    rows: List[dict] = []
    for path in paths or []:
        if not path or not path.exists():
            continue
        try:
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = LINE_RE.search(line)
                if m:
                    url = m.group("url")
                    rows.append({"url": url, "path": "/" + url.split("/", 3)[-1] if "/" in url[8:] else "/", "status_code": int(m.group("status")), "length": ""})
        except Exception as exc:
            logger.warning("目录扫描结果解析失败 %s: %s", path, exc)
    return rows

