import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from utils.file_utils import ensure_dir
from utils.logger import sanitize, setup_logger
from utils.time_utils import now_str


@dataclass
class CommandResult:
    module: str
    command: str
    returncode: int
    stdout: str
    stderr: str
    start_time: str
    end_time: str
    duration: float
    dry_run: bool = False


class CommandRunner:
    def __init__(self, output_dir: Path, log_dir: Path, timeout: int = 1800, dry_run: bool = False, verbose: bool = False):
        self.output_dir = ensure_dir(output_dir)
        self.log_dir = ensure_dir(log_dir)
        self.timeout = timeout
        self.dry_run = dry_run
        self.verbose = verbose
        self.logger = setup_logger(self.log_dir)
        self.audit_file = self.output_dir / "commands_audit.txt"
        self.results: List[CommandResult] = []

    def _format_command(self, cmd: List[str]) -> str:
        return " ".join(shlex.quote(str(part)) for part in cmd)

    def _write_audit(self, result: CommandResult) -> None:
        prefix = "[DRY-RUN] " if result.dry_run else ""
        block = (
            f"[{result.start_time}]\n"
            f"模块：{result.module}\n"
            f"命令：{prefix}{sanitize(result.command)}\n"
            f"返回码：{result.returncode}\n"
            f"耗时：{result.duration:.1f}s\n\n"
        )
        with self.audit_file.open("a", encoding="utf-8") as fp:
            fp.write(block)

    def run(self, module: str, cmd: List[str], timeout: Optional[int] = None) -> CommandResult:
        command = self._format_command(cmd)
        start = now_str()
        start_mono = time.monotonic()
        self.logger.info("执行命令 [%s]: %s", module, sanitize(command))
        if self.verbose or self.dry_run:
            print(f"[{module}] {'[DRY-RUN] ' if self.dry_run else ''}{command}")
        if self.dry_run:
            result = CommandResult(module, command, 0, "", "", start, now_str(), time.monotonic() - start_mono, True)
            self.results.append(result)
            self._write_audit(result)
            return result
        try:
            completed = subprocess.run(
                [str(x) for x in cmd],
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
                check=False,
            )
            stdout = completed.stdout if isinstance(completed.stdout, str) else (completed.stdout.decode("utf-8", errors="replace") if completed.stdout else "")
            stderr = completed.stderr if isinstance(completed.stderr, str) else (completed.stderr.decode("utf-8", errors="replace") if completed.stderr else "")
            result = CommandResult(
                module,
                command,
                completed.returncode,
                stdout,
                stderr,
                start,
                now_str(),
                time.monotonic() - start_mono,
            )
        except KeyboardInterrupt:
            self.logger.warning("用户中断命令: %s", sanitize(command))
            raise
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout.decode("utf-8", errors="replace") if exc.stdout else "")
            stderr = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr.decode("utf-8", errors="replace") if exc.stderr else "timeout")
            result = CommandResult(module, command, 124, stdout, stderr, start, now_str(), time.monotonic() - start_mono)
        except Exception as exc:
            result = CommandResult(module, command, 1, "", str(exc), start, now_str(), time.monotonic() - start_mono)
        self.logger.info("命令结束 [%s] rc=%s duration=%.1fs", module, result.returncode, result.duration)
        if result.stdout:
            self.logger.info("stdout摘要: %s", sanitize(result.stdout[:1000]))
        if result.stderr:
            self.logger.info("stderr摘要: %s", sanitize(result.stderr[:1000]))
        self.results.append(result)
        self._write_audit(result)
        return result

