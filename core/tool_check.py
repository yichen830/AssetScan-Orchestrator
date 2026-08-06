import shutil
from typing import Dict


TOOLS = ["nmap", "masscan", "fping", "httpx", "whatweb", "nuclei", "fscan", "feroxbuster", "dirsearch"]


def check_tools() -> Dict[str, dict]:
    status = {}
    for tool in TOOLS:
        path = shutil.which(tool)
        status[tool] = {"installed": bool(path), "path": path}
    return status

