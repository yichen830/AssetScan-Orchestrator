# YC SCAN Terminal UI / 终端界面说明

`yc scan` is the bilingual terminal interface for AssetScan-Orchestrator.
It runs in Linux terminals through Python `curses`, so it does not need a browser,
desktop GUI framework, or extra runtime dependency.

`yc scan` 是 AssetScan-Orchestrator 的中英双语终端界面。
它基于 Python `curses` 在 Linux 终端里运行，不需要浏览器、桌面 GUI 框架或额外运行时依赖。

## Install / 安装

Recommended editable install:

推荐使用 editable 安装：

```bash
cd AssetScan-Orchestrator
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

## Start / 启动

After installation:

安装后启动：

```bash
yc-scan
```

Alias:

别名：

```bash
ycscan
```

Without installation, run it from the repository root:

不安装时，也可以在仓库根目录直接运行：

```bash
python3 yc_scan_tui.py
```

## Controls / 按键

| Key / 按键 | Action / 操作 |
| --- | --- |
| `↑` / `↓` or `j` / `k` | Move between fields / 在字段之间移动 |
| `Enter` or `Space` | Edit text or toggle options / 编辑文本或切换开关 |
| `s` | Start scan / 启动扫描 |
| `q` or `Esc` | Quit / 退出 |

## Fields / 字段

| Field / 字段 | Meaning / 含义 |
| --- | --- |
| `目标 Target` | Single IP, CIDR, domain, or URL / 单个 IP、CIDR、域名或 URL |
| `目标文件 Target file` | Read targets from a file; this overrides Target / 从文件读取目标，会优先于单个目标 |
| `模式 Mode` | `safe`, `normal`, `deep`, or `aggressive` / 四种扫描模式 |
| `输出 Output` | Output directory / 输出目录 |
| `端口 Ports` | Optional ports such as `80,443,8080` / 可选端口，例如 `80,443,8080` |
| `预演 Dry run` | Print and audit commands without executing tools / 只打印和审计命令，不执行扫描工具 |
| `确认 Auto yes` | Confirm high-intensity modes / 确认执行高强度模式 |
| `Nuclei 检测` | Enable local nuclei templates / 启用本地 nuclei 模板 |
| `模板 Templates` | Local nuclei template path / 本地 nuclei 模板路径 |
| `目录扫描 Dirscan` | Enable low-thread directory scan / 启用低线程目录扫描 |
| `断点续扫 Resume` | Resume from `scan_state.json` / 从 `scan_state.json` 断点续扫 |

## Safety / 安全边界

Use `yc scan` only on explicitly authorized targets.
The terminal UI does not add exploit features; it only converts selected options
into the existing AssetScan-Orchestrator CLI arguments.

请只对明确授权的目标使用 `yc scan`。
终端界面不会新增漏洞利用能力；它只把你选择的配置转换成现有
AssetScan-Orchestrator CLI 参数。

`Dry run` is enabled by default. Use it to review command output before running a real scan.

`Dry run` 默认开启。建议先用它审计命令，再执行真实扫描。

## Release Smoke Test / 发布前冒烟

Run these commands before publishing to GitHub:

发布到 GitHub 前建议执行：

```bash
python3 -m unittest discover -s tests -v
python3 main.py --help
python3 yc_scan_tui.py --help
python3 main.py -t 192.168.1.10 --mode safe --dry-run -o /tmp/assetscan-smoke --reset-state
```

If installed in a virtual environment, also verify console scripts:

如果已在虚拟环境安装，也验证 console script：

```bash
.venv/bin/assetscan --help
.venv/bin/yc-scan --help
.venv/bin/ycscan --version
```
