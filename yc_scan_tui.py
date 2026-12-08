#!/usr/bin/env python3
import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

try:
    import curses
except ImportError:  # pragma: no cover - exercised on Windows without curses
    curses = None

from core.orchestrator import Orchestrator
from main import build_parser
from utils.console import error, info
from utils.file_utils import ensure_dir


MODES = ("safe", "normal", "deep", "aggressive")


@dataclass
class TuiConfig:
    target: str = "192.168.1.1"
    target_file: str = ""
    mode: str = "safe"
    output: str = "output"
    ports: str = ""
    dry_run: bool = True
    yes: bool = False
    enable_nuclei: bool = False
    nuclei_templates: str = ""
    enable_dirscan: bool = False
    resume: bool = False


@dataclass(frozen=True)
class Field:
    label: str
    attr: str
    kind: str = "text"
    choices: tuple[str, ...] = ()


FIELDS = (
    Field("目标 Target", "target"),
    Field("目标文件 Target file", "target_file"),
    Field("模式 Mode", "mode", "choice", MODES),
    Field("输出 Output", "output"),
    Field("端口 Ports", "ports"),
    Field("预演 Dry run", "dry_run", "bool"),
    Field("确认 Auto yes", "yes", "bool"),
    Field("Nuclei 检测", "enable_nuclei", "bool"),
    Field("模板 Templates", "nuclei_templates"),
    Field("目录扫描 Dirscan", "enable_dirscan", "bool"),
    Field("断点续扫 Resume", "resume", "bool"),
)


def build_cli_argv(config: TuiConfig) -> list[str]:
    argv: list[str] = []
    target_file = config.target_file.strip()
    target = config.target.strip()
    if target_file:
        argv.extend(["-f", target_file])
    elif target:
        argv.extend(["-t", target])
    else:
        raise ValueError("必须填写目标 Target 或目标文件 Target file")

    argv.extend(["-o", config.output.strip() or "output"])
    argv.extend(["--mode", config.mode if config.mode in MODES else "safe"])

    if config.ports.strip():
        argv.extend(["-p", config.ports.strip()])
    if config.dry_run:
        argv.append("--dry-run")
    if config.yes:
        argv.append("--yes")
    if config.enable_nuclei:
        argv.append("--enable-nuclei")
    if config.nuclei_templates.strip():
        argv.extend(["--nuclei-templates", config.nuclei_templates.strip()])
    if config.enable_dirscan:
        argv.append("--enable-dirscan")
    if config.resume:
        argv.append("--resume")
    return argv


def run_assetscan(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ensure_dir(Path(args.output))
    ensure_dir(Path("logs"))
    try:
        result = Orchestrator(args).run()
    except KeyboardInterrupt:
        error("用户中断，已安全退出。")
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        error(f"运行失败: {exc}")
        return 1
    info(f"扫描完成，结果目录: {result['scan_info']['output_dir']}")
    return 0


class YcScanApp:
    def __init__(self, stdscr, runner: Callable[[list[str]], int] = run_assetscan):
        self.stdscr = stdscr
        self.runner = runner
        self.config = TuiConfig()
        self.selected = 0
        self.status = "Enter 编辑/切换 edit/toggle | ↑↓/jk 移动 move | s 启动 start | q 退出 quit"

    def run(self) -> int:
        curses.curs_set(0)
        self._setup_colors()
        while True:
            self._draw()
            key = self.stdscr.getch()
            if key in (ord("q"), 27):
                return 0
            if key in (curses.KEY_UP, ord("k")):
                self.selected = (self.selected - 1) % len(FIELDS)
            elif key in (curses.KEY_DOWN, ord("j")):
                self.selected = (self.selected + 1) % len(FIELDS)
            elif key in (curses.KEY_ENTER, 10, 13, ord(" ")):
                self._activate_field(FIELDS[self.selected])
            elif key == ord("s"):
                return self._start_scan()

    def _setup_colors(self) -> None:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_CYAN, -1)
        curses.init_pair(2, curses.COLOR_GREEN, -1)
        curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(4, curses.COLOR_YELLOW, -1)
        curses.init_pair(5, curses.COLOR_RED, -1)

    def _draw(self) -> None:
        self.stdscr.erase()
        height, width = self.stdscr.getmaxyx()
        if height < 22 or width < 72:
            self._safe_addstr(0, 0, "终端太小 Terminal too small. Resize to at least 72x22.", curses.color_pair(5))
            self.stdscr.refresh()
            return

        self._draw_frame(width)
        row = 8
        for index, field in enumerate(FIELDS):
            selected = index == self.selected
            self._draw_field(row + index, 6, width - 12, field, selected)

        self._safe_addstr(height - 4, 6, "命令预览 Command preview:", curses.color_pair(4))
        try:
            preview = "python3 main.py " + " ".join(build_cli_argv(self.config))
        except ValueError as exc:
            preview = str(exc)
        self._safe_addstr(height - 3, 6, preview[: width - 12], curses.color_pair(1))
        self._safe_addstr(height - 2, 6, self.status[: width - 12], curses.color_pair(2))
        self.stdscr.refresh()

    def _draw_frame(self, width: int) -> None:
        title = [
            " __   __  ____      ____   ____    _    _   _ ",
            " \\ \\ / / / ___|    / ___| / ___|  / \\  | \\ | |",
            "  \\ V / | |   _____\\___ \\| |     / _ \\ |  \\| |",
            "   | |  | |__|_____|___) | |___ / ___ \\| |\\  |",
            "   |_|   \\____|    |____/ \\____/_/   \\_\\_| \\_|",
        ]
        for row, line in enumerate(title, start=1):
            self._safe_addstr(row, max(2, (width - len(line)) // 2), line, curses.color_pair(1) | curses.A_BOLD)
        self._safe_addstr(6, 6, "yc scan :: 离线资产扫描编排 / offline asset scan orchestrator", curses.color_pair(2))
        self._safe_addstr(6, width - 33, "[ 仅限授权目标 authorized only ]", curses.color_pair(4))

    def _draw_field(self, row: int, col: int, width: int, field: Field, selected: bool) -> None:
        value = getattr(self.config, field.attr)
        if isinstance(value, bool):
            shown = "ON" if value else "off"
        else:
            shown = str(value) if str(value) else "-"
        label = f"{field.label:<14}"
        text = f"{label} {shown}"
        attr = curses.color_pair(3) if selected else curses.color_pair(2)
        self._safe_addstr(row, col, text[:width].ljust(width), attr)

    def _activate_field(self, field: Field) -> None:
        value = getattr(self.config, field.attr)
        if field.kind == "bool":
            setattr(self.config, field.attr, not bool(value))
            return
        if field.kind == "choice":
            choices = field.choices
            current = choices.index(value) if value in choices else 0
            setattr(self.config, field.attr, choices[(current + 1) % len(choices)])
            return
        new_value = self._prompt(f"{field.label}: ", str(value))
        if new_value is not None:
            setattr(self.config, field.attr, new_value.strip())

    def _prompt(self, prompt: str, current: str) -> str | None:
        height, width = self.stdscr.getmaxyx()
        curses.curs_set(1)
        curses.echo()
        self._safe_addstr(height - 1, 0, " " * (width - 1))
        self._safe_addstr(height - 1, 0, f"{prompt}{current}")
        self.stdscr.move(height - 1, min(width - 2, len(prompt) + len(current)))
        try:
            raw = self.stdscr.getstr(height - 1, len(prompt), max(1, width - len(prompt) - 2))
        except KeyboardInterrupt:
            return None
        finally:
            curses.noecho()
            curses.curs_set(0)
        return raw.decode("utf-8", errors="ignore")

    def _start_scan(self) -> int:
        try:
            argv = build_cli_argv(self.config)
        except ValueError as exc:
            self.status = str(exc)
            return 0

        curses.endwin()
        print("yc scan 启动中 / launching:")
        print("python3 main.py " + " ".join(argv))
        return self.runner(argv)

    def _safe_addstr(self, row: int, col: int, text: str, attr: int = 0) -> None:
        height, width = self.stdscr.getmaxyx()
        if row < 0 or row >= height or col >= width:
            return
        self.stdscr.addstr(row, col, text[: max(0, width - col - 1)], attr)


def _run_curses() -> int:
    if curses is None:
        error("当前 Python 环境不支持 curses；请在 Kali/Linux 终端运行 yc-scan，或直接使用 assetscan CLI。")
        return 2
    return curses.wrapper(lambda stdscr: YcScanApp(stdscr).run())


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("assetscan-orchestrator")
    except Exception:
        return "0.2.0"


def build_tui_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="yc-scan",
        description="打开 YC SCAN 终端界面 / Open the YC SCAN terminal interface for AssetScan-Orchestrator.",
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_tui_parser()
    parser.add_argument("--version", action="version", version=f"yc scan {_version()}")
    parser.parse_args(argv)
    return _run_curses()


if __name__ == "__main__":
    raise SystemExit(main())
