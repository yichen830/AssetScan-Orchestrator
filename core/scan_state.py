import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from utils.time_utils import now_str


SUCCESS_STATUSES = {"success", "skipped"}


def target_fingerprint(targets: Iterable[str]) -> str:
    joined = "\n".join(sorted(str(t) for t in targets if t))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


class ScanState:
    def __init__(self, output_dir: Path, reset: bool = False):
        self.output_dir = output_dir
        self.path = output_dir / "scan_state.json"
        self.data: Dict[str, Any] = {
            "scan_id": "",
            "target_fingerprint": "",
            "mode": "",
            "started_at": now_str(),
            "updated_at": now_str(),
            "modules": {},
        }
        if reset and self.path.exists():
            self.path.unlink()
        else:
            self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            backup = self.output_dir / "scan_state.corrupt.json"
            backup.write_text(self.path.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
            return
        if isinstance(loaded, dict):
            self.data.update(loaded)
            self.data.setdefault("modules", {})

    def configure(self, targets: Iterable[str], mode: str) -> None:
        fingerprint = target_fingerprint(targets)
        previous_fingerprint = self.data.get("target_fingerprint", "")
        previous_mode = self.data.get("mode", "")
        if previous_fingerprint and (previous_fingerprint != fingerprint or previous_mode != mode):
            self.data["modules"] = {}
            self.data["scan_id"] = ""
            self.data["started_at"] = now_str()
        self.data["target_fingerprint"] = fingerprint
        self.data["mode"] = mode
        if not self.data.get("scan_id"):
            self.data["scan_id"] = f"{now_str()}-{self.data['target_fingerprint'][:12]}"
        self.save()

    def save(self) -> None:
        self.data["updated_at"] = now_str()
        self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")

    def should_skip(self, module: str, resume: bool, forced: Iterable[str]) -> bool:
        if not resume or module in set(forced):
            return False
        record = self.data.get("modules", {}).get(module, {})
        if record.get("status") not in SUCCESS_STATUSES:
            return False
        output_files = record.get("output_files") or []
        if not output_files:
            return False
        return all(Path(path).exists() for path in output_files)

    def output_files(self, module: str) -> List[Path]:
        record = self.data.get("modules", {}).get(module, {})
        return [Path(path) for path in record.get("output_files") or []]

    def mark_running(self, module: str) -> None:
        self.data.setdefault("modules", {})[module] = {
            "status": "running",
            "started_at": now_str(),
            "output_files": [],
        }
        self.save()

    def mark_skipped(self, module: str) -> None:
        record = dict(self.data.setdefault("modules", {}).get(module, {}))
        record["status"] = "skipped"
        record["skipped_at"] = now_str()
        self.data["modules"][module] = record
        self.save()

    def mark_finished(self, module: str, output_files: Iterable[Path], command_results: List[Any], dry_run: bool = False) -> None:
        status = "planned" if dry_run else "success"
        if not dry_run and any(getattr(result, "returncode", 0) != 0 for result in command_results):
            status = "failed"
        last_result: Optional[Any] = command_results[-1] if command_results else None
        self.data.setdefault("modules", {})[module] = {
            "status": status,
            "started_at": getattr(last_result, "start_time", ""),
            "ended_at": getattr(last_result, "end_time", now_str()),
            "command": getattr(last_result, "command", ""),
            "returncode": getattr(last_result, "returncode", 0 if not command_results else None),
            "stdout_file": getattr(last_result, "stdout_file", ""),
            "stderr_file": getattr(last_result, "stderr_file", ""),
            "duration": sum(float(getattr(result, "duration", 0.0) or 0.0) for result in command_results),
            "output_files": [str(path) for path in output_files if path],
            "error": getattr(last_result, "stderr", "")[:500] if status == "failed" and last_result else "",
        }
        self.save()

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.data)
