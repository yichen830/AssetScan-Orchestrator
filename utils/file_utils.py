from pathlib import Path
from typing import Iterable, List


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def read_lines(path: Path) -> List[str]:
    if not path or not path.exists():
        return []
    return path.read_text(encoding="utf-8", errors="ignore").splitlines()


def write_lines(path: Path, lines: Iterable[str]) -> None:
    ensure_dir(path.parent)
    line_list = list(lines)
    path.write_text("\n".join(line_list) + ("\n" if line_list else ""), encoding="utf-8")


def safe_name(value: str) -> str:
    cleaned = []
    for ch in value:
        cleaned.append(ch if ch.isalnum() else "_")
    return "".join(cleaned).strip("_")[:120] or "target"

