#!/usr/bin/env python3
import argparse
import traceback
from pathlib import Path

from core.orchestrator import Orchestrator
from utils.console import error, info
from utils.file_utils import ensure_dir
from utils.settings import load_settings, setting_int, setting_str

MODES = ["safe", "normal", "deep", "aggressive"]


def build_parser() -> argparse.ArgumentParser:
    settings = load_settings()
    default_mode = setting_str(settings, "scan", "default_mode", "safe")
    if default_mode not in MODES:
        default_mode = "safe"
    default_timeout = setting_int(settings, "scan", "default_timeout", 1800)
    default_threads = setting_int(settings, "scan", "default_threads", 50)
    default_rate = setting_int(settings, "scan", "default_rate", 5000)

    parser = argparse.ArgumentParser(description="AssetScan-Orchestrator 离线资产自动扫描编排平台")
    parser.add_argument("-t", "--target", help="单个目标，支持 IP、CIDR、域名、URL")
    parser.add_argument("-f", "--file", help="从文件读取目标")
    parser.add_argument("-o", "--output", default="output", help="输出目录，默认 output/")
    parser.add_argument("--mode", choices=MODES, default=default_mode, help=f"扫描模式，默认 {default_mode}")
    parser.add_argument("--dry-run", action="store_true", help="只打印计划执行的命令")
    parser.add_argument("--verbose", action="store_true", help="显示详细输出和异常堆栈")
    parser.add_argument("--yes", action="store_true", help="确认执行高强度或耗时扫描")
    parser.add_argument("--timeout", type=int, default=default_timeout, help=f"单条命令超时时间，默认 {default_timeout} 秒")
    parser.add_argument("--threads", type=int, default=default_threads, help=f"线程数，默认 {default_threads}")
    parser.add_argument("-p", "--ports", help="自定义端口，例如 22,80,443 或 1-1000")
    parser.add_argument("--full-port", action="store_true", help="全端口扫描")
    parser.add_argument("--top-ports", type=int, default=1000, help="扫描常见端口数量")
    parser.add_argument("--rate", type=int, default=default_rate, help=f"masscan 或 nmap min-rate，默认 {default_rate}")
    parser.add_argument("--enable-nuclei", action="store_true")
    parser.add_argument("--enable-fscan", action="store_true")
    parser.add_argument("--enable-dirscan", action="store_true")
    parser.add_argument("--enable-custom", action="store_true")
    parser.add_argument("--service-deep", action="store_true")
    parser.add_argument("--web-deep", action="store_true")
    parser.add_argument("--exclude-dangerous", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--nuclei-templates", help="指定 nuclei 本地模板目录")
    parser.add_argument("--dir-wordlist", default="wordlists/small_dirs.txt", help="指定目录扫描小字典；相对路径会依次在当前目录和包内资源目录查找")
    parser.add_argument("--max-dirscan-targets", type=int, default=25, help="目录扫描最多处理的 Web 目标数")
    parser.add_argument("--batch-size", type=int, default=256, help="大网段分批大小")
    parser.add_argument("--resume", action="store_true", help="从输出目录 scan_state.json 断点续扫")
    parser.add_argument("--force-module", default="", help="逗号分隔的模块名，断点续扫时强制重跑，例如 nmap,httpx")
    parser.add_argument("--reset-state", action="store_true", help="运行前清空输出目录中的 scan_state.json")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not args.target and not args.file:
        parser.error("必须指定 -t/--target 或 -f/--file")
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
        if args.verbose:
            traceback.print_exc()
        error(f"运行失败: {exc}")
        return 1
    info(f"扫描完成，结果目录: {result['scan_info']['output_dir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
