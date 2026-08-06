from pathlib import Path
from typing import Dict, List

from core.runner import CommandRunner
from utils.file_utils import safe_name


def run_dirscan(args, runner: CommandRunner, tool_status: Dict[str, dict], urls: List[str]) -> List[Path]:
    if not args.enable_dirscan or not urls:
        return []
    wordlist = Path(args.dir_wordlist or "wordlists/small_dirs.txt")
    if not wordlist.exists():
        runner.logger.warning("跳过目录扫描：字典不存在 %s", wordlist)
        return []
    outputs: List[Path] = []
    threads = str(min(args.threads, 10))
    for url in urls:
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

