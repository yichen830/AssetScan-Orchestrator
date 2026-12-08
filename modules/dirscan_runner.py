from pathlib import Path
from typing import Dict, List

from core.runner import CommandRunner
from utils.file_utils import safe_name
from utils.paths import DEFAULT_WORDLIST, resolve_wordlist


def run_dirscan(args, runner: CommandRunner, tool_status: Dict[str, dict], urls: List[str]) -> List[Path]:
    if not args.enable_dirscan or not urls:
        return []
    wordlist = resolve_wordlist(args.dir_wordlist)
    if wordlist is None:
        runner.logger.warning("跳过目录扫描：字典不存在 %s", args.dir_wordlist or DEFAULT_WORDLIST)
        return []
    outputs: List[Path] = []
    threads = str(min(args.threads, 10))
    max_targets = max(0, int(getattr(args, "max_dirscan_targets", 25) or 25))
    selected_urls = urls[:max_targets] if max_targets else []
    if len(urls) > len(selected_urls):
        runner.logger.warning("目录扫描目标过多，仅处理前 %s 个，跳过 %s 个", len(selected_urls), len(urls) - len(selected_urls))
    for url in selected_urls:
        if tool_status.get("feroxbuster", {}).get("installed"):
            out = runner.output_dir / f"dirscan_{safe_name(url)}.txt"
            cmd = ["feroxbuster", "-u", url, "-w", str(wordlist), "-t", threads, "-x", "php,html,js,txt", "-k", "-n", "-o", str(out)]
            runner.run("feroxbuster", cmd)
        elif tool_status.get("dirsearch", {}).get("installed"):
            out = runner.output_dir / f"dirsearch_{safe_name(url)}.txt"
            cmd = ["dirsearch", "-u", url, "-w", str(wordlist), "-t", threads, "-e", "php,html,js,txt", "-o", str(out)]
            runner.run("dirsearch", cmd)
        else:
            runner.logger.info("跳过目录扫描：feroxbuster/dirsearch 未安装")
            break
        outputs.append(out)
    return outputs
