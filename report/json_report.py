import json
from pathlib import Path


def write_json_report(result: dict, output_dir: Path) -> Path:
    path = output_dir / "result.json"
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return path

