import ipaddress
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlparse

from utils.file_utils import read_lines, write_lines

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_][A-Za-z0-9_-]{0,62}\.)+[A-Za-z]{2,63}$|^[A-Za-z0-9_-]+\.local$")


def _unique(items: Iterable[str]) -> List[str]:
    seen = set()
    out = []
    for item in items:
        value = item.strip()
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def classify_target(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return "web"
    try:
        ipaddress.ip_network(value, strict=False)
        return "ip"
    except ValueError:
        pass
    if DOMAIN_RE.match(value):
        return "domain"
    return "unknown"


def parse_targets(target: Optional[str], file_path: Optional[Path], output_dir: Path) -> Dict[str, List[str]]:
    raw: List[str] = []
    if target:
        raw.append(target)
    if file_path:
        raw.extend(read_lines(file_path))
    cleaned = []
    for line in raw:
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        cleaned.append(value.split("#", 1)[0].strip())
    all_targets = _unique(cleaned)
    ips, web, domains, unknown = [], [], [], []
    for item in all_targets:
        kind = classify_target(item)
        if kind == "ip":
            ips.append(item)
        elif kind == "web":
            web.append(item)
        elif kind == "domain":
            domains.append(item)
        else:
            unknown.append(item)
    result = {"all": all_targets, "ips": ips, "web": web, "domains": domains, "unknown": unknown}
    write_lines(output_dir / "targets_all.txt", all_targets)
    write_lines(output_dir / "targets_ip.txt", ips)
    write_lines(output_dir / "targets_web.txt", web)
    write_lines(output_dir / "targets_domain.txt", domains)
    write_lines(output_dir / "targets_unknown.txt", unknown)
    return result
