import logging
import re
from pathlib import Path

from utils.file_utils import ensure_dir

SENSITIVE_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|token|cookie|authorization)=\S+"),
    re.compile(r"(?i)(Authorization:\s*)\S+"),
    re.compile(r"(?i)(Cookie:\s*)\S+"),
]


def sanitize(text: str) -> str:
    if text is None:
        return ""
    value = str(text)
    for pattern in SENSITIVE_PATTERNS:
        value = pattern.sub(lambda m: m.group(1) + "***" if m.groups() else "***", value)
    return value


def setup_logger(log_dir: Path) -> logging.Logger:
    ensure_dir(log_dir)
    logger = logging.getLogger("assetscan")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for h in logger.handlers[:]:
        h.close()
        logger.removeHandler(h)
    handler = logging.FileHandler(log_dir / "scan.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    return logger
