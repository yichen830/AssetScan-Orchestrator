import re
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
    stdout_file: str
    stderr_file: str
    start_time: str
    end_time: str
    duration: float
    dry_run: bool = False

    def to_record(self, max_output_chars: int = 1000) -> dict:
        stdout = self.stdout or ""
        stderr = self.stderr or ""
        return {
            "module": self.module,
            "command": self.command,
            "returncode": self.returncode,
            "stdout": stdout[:max_output_chars],
            "stderr": stderr[:max_output_chars],
            "stdout_truncated": len(stdout) > max_output_chars,
            "stderr_truncated": len(stderr) > max_output_chars,
            "stdout_file": self.stdout_file,
            "stderr_file": self.stderr_file,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
            "dry_run": self.dry_run,
        }


class CommandRunner:
    def __init__(self, output_dir: Path, log_dir: Path, timeout: int = 1800, dry_run: bool = False, verbose: bool = False):
        self.output_dir = ensure_dir(output_dir)
        self.log_dir = ensure_dir(log_dir)
        self.timeout = timeout
        self.dry_run = dry_run
        self.verbose = verbose
        self.logger = setup_logger(self.log_dir)
        self.audit_file = self.output_dir / "commands_audit.txt"
        self.command_output_dir = ensure_dir(self.output_dir / "command_outputs")
        self.results: List[CommandResult] = []

    def _release_logger_handlers(self) -> None:
        for handler in self.logger.handlers[:]:
            handler.flush()
            handler.close()
            self.logger.removeHandler(handler)

    def _ensure_logger_handlers(self) -> None:
        if not self.logger.handlers:
            self.logger = setup_logger(self.log_dir)

    def _format_command(self, cmd: List[str]) -> str:
        return " ".join(shlex.quote(str(part)) for part in cmd)

    def _write_audit(self, result: CommandResult) -> None:
        prefix = "[DRY-RUN] " if result.dry_run else ""
        stdout_line = f"stdout：{result.stdout_file}\n" if result.stdout_file else ""
        stderr_line = f"stderr：{result.stderr_file}\n" if result.stderr_file else ""
        block = (
            f"[{result.start_time}]\n"
            f"模块：{result.module}\n"
            f"命令：{prefix}{sanitize(result.command)}\n"
            f"返回码：{result.returncode}\n"
            f"{stdout_line}"
            f"{stderr_line}"
            f"耗时：{result.duration:.1f}s\n\n"
        )
        with self.audit_file.open("a", encoding="utf-8") as fp:
            fp.write(block)

    def _output_paths(self, module: str, start_mono: float) -> tuple[Path, Path]:
        safe_module = re.sub(r"[^A-Za-z0-9_.-]+", "_", module).strip("_") or "command"
        stamp = f"{int(time.time())}_{int(start_mono * 1000)}"
        return self.command_output_dir / f"{stamp}_{safe_module}.stdout", self.command_output_dir / f"{stamp}_{safe_module}.stderr"

    def run(self, module: str, cmd: List[str], timeout: Optional[int] = None) -> CommandResult:
        self._ensure_logger_handlers()
        command = self._format_command(cmd)
        start = now_str()
        start_mono = time.monotonic()
        self.logger.info("执行命令 [%s]: %s", module, sanitize(command))
        if self.verbose or self.dry_run:
            print(f"[{module}] {'[DRY-RUN] ' if self.dry_run else ''}{command}")
        if self.dry_run:
            result = CommandResult(module, command, 0, "", "", "", "", start, now_str(), time.monotonic() - start_mono, True)
            self.results.append(result)
            self._write_audit(result)
            self._release_logger_handlers()
            return result
        stdout_path, stderr_path = self._output_paths(module, start_mono)
        try:
            with stdout_path.open("w", encoding="utf-8", errors="replace") as stdout_fp, stderr_path.open("w", encoding="utf-8", errors="replace") as stderr_fp:
                completed = subprocess.run(
                    [str(x) for x in cmd],
                    stdout=stdout_fp,
                    stderr=stderr_fp,
                    text=True,
                    timeout=timeout or self.timeout,
                    check=False,
                )
            stdout = stdout_path.read_text(encoding="utf-8", errors="replace")
            stderr = stderr_path.read_text(encoding="utf-8", errors="replace")
            result = CommandResult(
                module,
                command,
                completed.returncode,
                stdout,
                stderr,
                str(stdout_path),
                str(stderr_path),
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
            stdout_path.write_text(stdout, encoding="utf-8", errors="replace")
            stderr_path.write_text(stderr, encoding="utf-8", errors="replace")
            result = CommandResult(module, command, 124, stdout, stderr, str(stdout_path), str(stderr_path), start, now_str(), time.monotonic() - start_mono)
        except Exception as exc:
            stdout_path.write_text("", encoding="utf-8")
            stderr_path.write_text(str(exc), encoding="utf-8", errors="replace")
            result = CommandResult(module, command, 1, "", str(exc), str(stdout_path), str(stderr_path), start, now_str(), time.monotonic() - start_mono)
        self.logger.info("命令结束 [%s] rc=%s duration=%.1fs", module, result.returncode, result.duration)
        if result.stdout:
            self.logger.info("stdout摘要: %s", sanitize(result.stdout[:1000]))
        if result.stderr:
            self.logger.info("stderr摘要: %s", sanitize(result.stderr[:1000]))
        self.results.append(result)
        self._write_audit(result)
        self._release_logger_handlers()
        return result
