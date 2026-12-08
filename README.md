# AssetScan-Orchestrator 离线资产自动扫描编排平台

[![CI](https://github.com/yichen830/AssetScan-Orchestrator/actions/workflows/ci.yml/badge.svg)](https://github.com/yichen830/AssetScan-Orchestrator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

AssetScan-Orchestrator 是一个面向授权内网安全评估、渗透测试前期信息收集、资产摸排和安全巡检的离线 CLI 工具。项目不实现攻击代码，不连接外部 API，不上传数据，不自动下载模板或字典，只编排 Kali 本机已安装的安全工具并统一解析、聚合和报告。

## 功能特性

- 支持 IP、CIDR、URL、域名和文件批量导入，自动去重分类。
- 自动检测 nmap、masscan、fping、httpx、whatweb、nuclei、fscan、feroxbuster、dirsearch。
- 支持 safe、normal、deep、aggressive 四种模式。
- 支持存活探测、端口扫描、服务识别、Web 指纹、本地 nuclei 模板检测、小字典目录探测。
- 生成 `result.json`、`summary.txt`、`report.html`。
- 记录 `logs/scan.log`、`output/commands_audit.txt` 和 `output/command_outputs/`。
- 支持 `--dry-run` 只打印和审计命令。
- 支持 `scan_state.json` 记录任务状态，并通过 `--resume` 断点续扫。

## 适用场景

- 企业内网资产摸排
- 授权渗透测试前期信息收集
- 安全巡检和暴露面核查
- 基线核查辅助和报告归档

## 安全边界

允许资产发现、端口扫描、服务识别、Web 指纹识别、本地模板安全检测、非破坏性目录探测、风险提示、修复建议、报告生成和命令审计。

禁止 getshell、反弹 shell、木马后门、自动漏洞利用、自动写入或上传目标文件、读取敏感数据、导出数据库、暴力破解、弱口令爆破、凭据喷洒、绕过认证、DoS/DDoS、破坏性 POC，以及 destructive、intrusive、dos、bruteforce 类型模板。

## 项目结构

```text
AssetScan-Orchestrator/
├── main.py
├── config/
├── core/
├── modules/
├── parsers/
├── report/
├── utils/
├── scripts/
├── examples/
├── output/
├── logs/
└── wordlists/
```

## 环境要求

- Python 3.10 及以上版本。
- 核心 Python 逻辑只依赖标准库；读取 `config/*.yaml` 时如已安装 PyYAML 会自动使用，否则回退到内置默认值。
- 扫描能力取决于 Kali 本机已安装工具。

## 安装方法

使用虚拟环境开发：

```bash
cd AssetScan-Orchestrator
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
assetscan --help
```

安装为本机 CLI：

```bash
pipx install -e .
assetscan -t 192.168.1.10 --mode safe --dry-run
```

不安装，直接在项目目录运行：

```bash
cd AssetScan-Orchestrator
python3 -m unittest discover -s tests
python3 main.py -t 192.168.1.10 --mode safe --dry-run
```

启动中英双语终端界面 / Start the bilingual terminal UI:

```bash
yc-scan
# 或 / or
ycscan
```

如果没有安装 CLI，也可以在项目目录直接运行 / Without installation, run it from the repository root:

```bash
python3 yc_scan_tui.py
```

终端界面按键 / Terminal UI controls:

- `↑` / `↓` 或 `j` / `k`：移动字段 / move between fields
- `Enter` 或 `Space`：编辑或切换 / edit or toggle
- `s`：启动扫描 / start scan
- `q` 或 `Esc`：退出 / quit

详细说明见 `docs/YC_SCAN_GUI.md`。

## 依赖工具说明

- nmap：端口扫描和服务识别
- masscan：aggressive 模式下快速端口发现
- fping：CIDR 存活探测
- httpx：Web 存活和指纹识别
- whatweb：Web 技术栈识别
- nuclei：仅使用本地模板，默认关闭
- fscan：使用 `-nopoc -nobr` 安全识别模式，默认关闭
- feroxbuster/dirsearch：小字典、低线程目录探测，默认关闭

## 使用示例

低风险巡检：

```bash
python3 main.py -t 192.168.1.0/24 --mode safe
```

常规扫描：

```bash
python3 main.py -t 192.168.1.0/24 --mode normal
```

深度扫描：

```bash
python3 main.py -t 192.168.1.0/24 --mode deep --yes
```

高强度资产发现：

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --full-port --rate 5000 --yes
```

高强度 Web 指纹：

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --web-deep --yes
```

启用 nuclei 本地模板：

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --enable-nuclei --nuclei-templates /root/nuclei-templates --yes
```

启用 fscan 安全识别：

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --enable-fscan --yes
```

启用目录扫描：

```bash
python3 main.py -t http://192.168.1.10 --enable-dirscan --dir-wordlist wordlists/small_dirs.txt --yes
```

只打印命令不执行：

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --full-port --dry-run --yes
```

中断后断点续扫：

```bash
assetscan -t 192.168.1.0/24 --mode aggressive --full-port --yes --resume
```

强制重跑指定模块：

```bash
assetscan -t 192.168.1.0/24 --mode aggressive --yes --resume --force-module nmap,httpx
```

## 模式区别

- safe：nmap 常见端口、httpx、whatweb；不调用 nuclei、fscan、目录扫描、全端口扫描。
- normal：nmap 服务识别、httpx、whatweb；添加 `--enable-nuclei` 后执行 low/medium 本地模板。
- deep：需要 `--yes`；nmap 全端口和脚本服务识别，可选 nuclei/fscan。
- aggressive：需要 `--yes`；可使用 masscan 全端口发现、nmap 精准识别、深度 Web 指纹、本地 nuclei、fscan 安全模式和小字典目录探测。

## nuclei 本地模板

必须显式添加 `--enable-nuclei`。建议同时指定 `--nuclei-templates /path/to/local/templates`。程序不会自动更新模板，默认输出 `output/nuclei.jsonl`，并固定排除 `dos,intrusive,destructive,bruteforce,brute,fuzz,dast,oast` 标签。

## fscan 安全模式

必须显式添加 `--enable-fscan`。默认命令使用 `fscan -h TARGET -nopoc -nobr -o output/fscan.txt`，禁止 POC 和弱口令爆破。不同版本参数可能不同，请按本地版本手动调整等效安全参数。

## 目录扫描

必须显式添加 `--enable-dirscan`。默认使用 `wordlists/small_dirs.txt`，线程不超过 10，最多处理前 25 个 Web 目标，不递归爆扫，不做 fuzz 和参数爆破。目录扫描可能产生较多请求，应在授权窗口内使用，可用 `--max-dirscan-targets` 调整上限。

`--dir-wordlist` 指定的相对路径会依次在当前工作目录和包内资源目录中查找，安装后可在任意目录运行。

## 自定义工具配置

编辑 `config/tools.yaml`，将需要执行的工具设置为 `enabled: true`。支持变量 `{targets_file}`、`{web_targets_file}`、`{output_dir}`、`{log_dir}`。

`config/settings.yaml` 中的 `scan`、`safety`、`web` 三段分别控制 CLI 默认值（模式、超时、线程、速率）、安全阈值（哪些模式需要 `--yes`、免确认的最大 rate）和 Web 端口列表，修改后无需改代码。

## dry-run 审计模式

`--dry-run` 不执行外部工具，只打印计划命令并写入 `output/commands_audit.txt`，适合扫描前审批。真实执行时，每条命令的 stdout/stderr 会写入 `output/command_outputs/`，报告和审计文件记录对应路径。

## 断点续扫

每次运行会写入 `output/scan_state.json`，记录模块状态、返回码、耗时、命令和输出文件路径。添加 `--resume` 后，程序会跳过上次成功且输出文件仍存在的模块；如果输出文件缺失、模块失败或被 `--force-module` 指定，则会重新执行。`--reset-state` 可清空旧状态后重新扫描。

## 报告说明

- `output/result.json`：完整结构化结果
- `output/summary.txt`：纯文本摘要和优先处理建议
- `output/report.html`：单文件离线 HTML 报告
- `output/scan_state.json`：模块执行状态，用于断点续扫
- `logs/scan.log`：程序日志
- `output/commands_audit.txt`：命令审计
- `output/command_outputs/`：每条外部命令的 stdout/stderr 原始输出

## 常见问题

Q: 工具未安装会失败吗？
A: 不会。程序会记录跳过原因并继续后续模块。

Q: 是否会联网下载模板？
A: 不会。nuclei 只使用本地模板目录，项目不会自动更新。

Q: 能扫公网吗？
A: 项目定位是授权内网评估，示例和建议均使用内网地址。请只在明确授权范围内使用。

## 简历项目描述

AssetScan-Orchestrator 离线资产自动扫描编排平台

基于 Python 开发了一套适用于企业内网安全巡检和渗透测试前期信息收集的自动化扫描编排平台。平台支持批量导入 IP、CIDR、URL 和域名资产，自动检测本机 nmap、masscan、httpx、whatweb、nuclei、fscan 等安全工具安装状态，并根据 safe、normal、deep、aggressive 四种模式自动调度扫描任务。项目实现了存活探测、端口发现、服务识别、Web 指纹识别、本地模板检测、风险规则匹配、资产画像聚合、HTML/JSON/TXT 报告生成和命令审计功能，可用于企业内网资产摸排、安全巡检和基线核查辅助。

## 许可证

本项目采用 [MIT License](LICENSE)。许可证仅约束代码本身的使用与分发，不构成对任何目标资产进行扫描的授权；使用前请确认已获得目标资产所有者的明确书面授权。

## 合法授权声明

本项目仅用于合法授权的内网安全评估、安全巡检和资产管理。使用者必须确保目标资产属于本人或已获得明确书面授权。任何未授权扫描、攻击、破坏、数据获取或规避访问控制的行为均与本项目无关。
