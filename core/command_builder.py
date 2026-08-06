from pathlib import Path
from typing import Iterable, List


def port_spec(args, default_top: int = 1000) -> List[str]:
    if getattr(args, "ports", None):
        return ["-p", args.ports]
    if getattr(args, "full_port", False):
        return ["-p-"]
    return ["--top-ports", str(getattr(args, "top_ports", default_top) or default_top)]


def join_targets(targets: Iterable[str]) -> str:
    return " ".join(str(t) for t in targets if t)


def existing_file(path: Path) -> bool:
    return path.exists() and path.stat().st_size > 0
