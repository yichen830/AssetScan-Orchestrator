"""Locate bundled resource files without depending on the current working directory.

Lookup order:
1. the project root when running from a repository checkout or an editable install
2. ``<sys.prefix>/share/assetscan`` when installed from a wheel (``pipx install .``)
"""
import sys
from pathlib import Path
from typing import Optional, Union

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PACKAGE_ROOT / "config"
WORDLIST_DIR = PACKAGE_ROOT / "wordlists"
DATA_ROOT = Path(sys.prefix) / "share" / "assetscan"

DEFAULT_WORDLIST = "wordlists/small_dirs.txt"


def resource_path(*parts: str) -> Path:
    """Return the first existing bundled resource, or the in-repo location for error messages."""
    relative = Path(*parts)
    for base in (PACKAGE_ROOT, DATA_ROOT):
        candidate = base / relative
        if candidate.exists():
            return candidate
    return PACKAGE_ROOT / relative


def resolve_wordlist(value: Union[str, Path, None]) -> Optional[Path]:
    """Resolve a wordlist path; relative paths are also looked up inside the bundled resources."""
    path = Path(value) if value else Path(DEFAULT_WORDLIST)
    if path.exists():
        return path
    if not path.is_absolute():
        bundled = resource_path(*path.parts)
        if bundled.exists():
            return bundled
    return None
