# AssetScan-Orchestrator 内网使用手册

> 面向企业内网安全巡检、渗透测试前期信息收集、资产摸排和漏洞发现的离线自动化扫描编排平台。

---

## 目录

- [环境准备](#环境准备)
- [工具安装检查](#工具安装检查)
- [快速上手](#快速上手)
- [四种扫描模式详解](#四种扫描模式详解)
- [常用场景命令](#常用场景命令)
- [漏洞扫描（nuclei）](#漏洞扫描nuclei)
- [全部参数说明](#全部参数说明)
- [输出文件说明](#输出文件说明)
- [风险规则一览](#风险规则一览)
- [自定义工具配置](#自定义工具配置)
- [安全边界说明](#安全边界说明)
- [常见问题](#常见问题)

---

## 环境准备

### 系统要求

- Kali Linux（推荐）或任何安装了安全工具的 Linux
- Python 3.10+
- 无需 pip install，核心逻辑只依赖 Python 标准库

### 进入项目目录

```bash
cd /path/to/AssetScan-Orchestrator
```

### 验证安装

```bash
# 跑单元测试
python3 -m unittest discover -s tests -v

# dry-run 测试
python3 main.py -t 192.168.1.1 --mode safe --dry-run

# 安装 CLI 命令
python3 -m pip install -e .
assetscan --help
```

---

## 工具安装检查

程序启动时会自动检测以下工具，**缺失的工具会跳过，不会中断扫描**：

| 工具 | 用途 | 安装命令 |
|------|------|---------|
| nmap | 端口扫描、服务识别 | `apt install nmap` |
| masscan | aggressive 模式快速端口发现 | `apt install masscan` |
| fping | CIDR 存活探测 | `apt install fping` |
| httpx | Web 存活检测、指纹识别 | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| whatweb | Web 技术栈识别 | `apt install whatweb` |
| nuclei | CVE 漏洞模板检测 | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| fscan | 内网综合扫描（安全模式） | 从 GitHub 下载 release |
| feroxbuster | 目录探测 | `apt install feroxbuster` |
| dirsearch | 目录探测（备选） | `apt install dirsearch` |

### nuclei 模板安装

```bash
# 下载模板到默认目录
nuclei -update-templates

# 模板位置（通常在以下之一）
ls ~/.local/nuclei-templates
ls ~/nuclei-templates

# 查看模板数量
find ~/.local/nuclei-templates -name "*.yaml" | wc -l
```

---

## 快速上手

### 1. 低风险资产摸排（不触发任何高风险操作）

```bash
python3 main.py -t 192.168.1.0/24 --mode safe
```

执行内容：nmap 常见 100 端口 + httpx + whatweb

### 2. 常规安全巡检

```bash
python3 main.py -t 192.168.1.0/24 --mode normal
```

执行内容：nmap 1000 端口 + 服务版本识别 + httpx + whatweb

### 3. 深度扫描 + 漏洞检测

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive \
  --enable-nuclei \
  --nuclei-templates ~/.local/nuclei-templates \
  --enable-dirscan \
  --yes
```

执行内容：masscan 端口发现 → nmap 服务识别 → httpx/whatweb Web 指纹 → nuclei CVE 模板 → feroxbuster 目录探测

### 4. 只看命令不执行（审批模式）

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --full-port --dry-run --yes
```

所有命令只打印不执行，结果写入 `output/commands_audit.txt`。真实执行时，外部工具的 stdout/stderr 会落盘到 `output/command_outputs/`。

---

## 四种扫描模式详解

| 模式 | 需要 --yes | nmap | masscan | httpx/whatweb | nuclei | fscan | 目录扫描 |
|------|-----------|------|---------|--------------|--------|-------|---------|
| safe | 否 | top 100 端口 | 否 | ✅ | 否 | 否 | 否 |
| normal | 否 | top 1000 + 服务版本 | 否 | ✅ | 可选 | 否 | 否 |
| deep | **是** | 全端口 + 脚本识别 | 否 | ✅ | 可选 | 可选 | 否 |
| aggressive | **是** | 全端口快速 | ✅ | 深度指纹 | 可选 | 可选 | 可选 |

- **safe**：适合日常巡检，速度快，风险低
- **normal**：适合常规资产摸排，识别服务版本
- **deep**：适合深度评估，全端口扫描 + 脚本识别
- **aggressive**：适合授权渗透测试前的全面信息收集

---

## 常用场景命令

### 场景 1：快速摸排一个 C 段有哪些存活主机和服务

```bash
python3 main.py -t 192.168.1.0/24 --mode safe
```

### 场景 2：扫指定端口的 Web 服务

```bash
python3 main.py -t 192.168.1.0/24 -p 80,443,8080,8443 --mode normal
```

### 场景 3：从文件批量导入目标

```bash
# targets.txt 内容示例：
# 192.168.1.10
# 192.168.1.0/24
# http://10.0.0.1:8080
# intranet.company.local

python3 main.py -f targets.txt --mode normal
```

### 场景 4：全端口扫描 + CVE 漏洞检测 + 目录探测

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive \
  --full-port \
  --rate 5000 \
  --enable-nuclei \
  --nuclei-templates ~/.local/nuclei-templates \
  --enable-dirscan \
  --yes
```

### 场景 5：只做 Web 深度指纹

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --web-deep --yes
```

### 场景 6：指定输出目录

```bash
python3 main.py -t 192.168.1.0/24 --mode safe -o /tmp/scan_20250101
```

### 场景 7：自定义超时时间（大网段建议加大）

```bash
python3 main.py -t 10.0.0.0/16 --mode aggressive --timeout 3600 --yes
```

### 场景 8：中断后断点续扫

```bash
assetscan -t 10.0.0.0/16 --mode aggressive --timeout 3600 --yes --resume
```

### 场景 9：断点续扫时强制重跑指定模块

```bash
assetscan -t 10.0.0.0/16 --mode aggressive --yes --resume --force-module nmap,httpx
```

---

## 漏洞扫描（nuclei）

nuclei 是本项目的核心漏洞检测能力。它使用本地模板对 Web 服务进行 CVE 级别检测。

### 启用方式

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive \
  --enable-nuclei \
  --nuclei-templates ~/.local/nuclei-templates \
  --yes
```

### 模板覆盖范围（当前 13320+ 模板）

| 类别 | 示例 |
|------|------|
| Apache HTTPD | CVE-2021-41773 路径穿越、CVE-2021-42013 绕过、CVE-2024-38472 |
| Nginx | CVE-2021-23017 DNS 解析、CVE-2019-20372 请求走私 |
| Tomcat | CVE-2017-12617 PUT 上传、CVE-2019-0232 CGI RCE |
| Spring Boot | Actuator 信息泄露、SpEL 注入 |
| Log4j | CVE-2021-44228 (Log4Shell) |
| Redis/MongoDB/Elasticsearch | 未授权访问检测 |
| Jenkins/Grafana/Kibana | 管理面暴露检测 |
| 通用 | 目录遍历、信息泄露、默认凭据、SQLi、XSS、SSRF |

### 按严重级别过滤

不同模式自动匹配不同严重级别：

| 模式 | nuclei 严重级别 |
|------|----------------|
| normal | low, medium |
| deep | low, medium, high |
| aggressive | low, medium, high, critical |

### 安全限制

- 固定排除 `dos,intrusive,destructive,bruteforce,brute,fuzz,dast,oast` 标签的模板
- 可用 `--no-exclude-dangerous` 取消排除（不推荐）
- 不会自动下载或更新模板
- 输出文件为 `output/nuclei.jsonl`，解析器兼容旧版文本输出

### nuclei 超时处理

全量模板扫描可能耗时较长。如果超时：

```bash
# 方案 1：加大超时
python3 main.py -t 192.168.1.0/24 --mode aggressive \
  --enable-nuclei --timeout 600 --yes

# 方案 2：只扫特定严重级别（修改源码或使用自定义命令）
# 方案 3：缩小扫描范围，只扫已发现的 Web 目标
```

---

## 全部参数说明

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-t, --target` | 无 | 单个目标（IP/CIDR/域名/URL） |
| `-f, --file` | 无 | 从文件读取目标（每行一个） |
| `-o, --output` | `output` | 输出目录 |
| `--mode` | `safe` | 扫描模式：safe/normal/deep/aggressive |
| `--dry-run` | 否 | 只打印命令，不执行 |
| `--verbose` | 否 | 显示详细输出 |
| `--yes` | 否 | 确认执行高强度扫描 |
| `--timeout` | `1800` | 单条命令超时（秒） |
| `--threads` | `50` | 线程数 |
| `-p, --ports` | 无 | 自定义端口（如 `22,80,443` 或 `1-1000`） |
| `--full-port` | 否 | 全端口扫描（1-65535） |
| `--top-ports` | `1000` | 扫描常见端口数量 |
| `--rate` | `5000` | masscan/nmap 发包速率 |
| `--enable-nuclei` | 否 | 启用 nuclei 漏洞检测 |
| `--enable-fscan` | 否 | 启用 fscan 安全识别 |
| `--enable-dirscan` | 否 | 启用目录探测 |
| `--enable-custom` | 否 | 启用自定义工具 |
| `--service-deep` | 否 | nmap 深度服务识别（-A -O） |
| `--web-deep` | 否 | httpx/whatweb 深度指纹 |
| `--resume` | 否 | 读取 `scan_state.json`，跳过上次成功且输出文件仍存在的模块 |
| `--force-module` | 空 | 逗号分隔的模块名，断点续扫时强制重跑，如 `nmap,httpx` |
| `--reset-state` | 否 | 运行前清空当前输出目录的 `scan_state.json` |
| `--exclude-dangerous` | 是 | 排除 nuclei 危险模板 |
| `--no-exclude-dangerous` | - | 不排除危险模板 |
| `--nuclei-templates` | 无 | nuclei 模板目录路径 |
| `--dir-wordlist` | `wordlists/small_dirs.txt` | 目录扫描字典 |
| `--max-dirscan-targets` | `25` | 目录扫描最多处理的 Web 目标数 |
| `--batch-size` | `256` | 大网段分批大小 |

---

## 输出文件说明

每次扫描在输出目录下生成以下文件：

### 报告文件

| 文件 | 格式 | 内容 |
|------|------|------|
| `result.json` | JSON | 完整结构化结果（资产、端口、Web、风险、命令） |
| `summary.txt` | TXT | 纯文本摘要：目标数、存活主机、开放端口、风险统计、优先处理建议 |
| `report.html` | HTML | 单文件离线报告，可直接浏览器打开 |
| `scan_state.json` | JSON | 模块执行状态，用于断点续扫 |

### 审计文件

| 文件 | 内容 |
|------|------|
| `commands_audit.txt` | 所有执行的命令、返回码、耗时、stdout/stderr 路径 |
| `command_outputs/` | 每条外部命令的 stdout/stderr 原始输出 |
| `logs/scan.log` | 程序运行日志 |

### 中间数据文件

| 文件 | 内容 |
|------|------|
| `targets_all.txt` | 所有目标（去重后） |
| `targets_ip.txt` | IP 目标 |
| `targets_web.txt` | URL 目标 |
| `targets_domain.txt` | 域名目标 |
| `targets_unknown.txt` | 未识别或未扫描的目标 |
| `alive_hosts.txt` | 存活主机列表 |
| `web_targets.txt` | Web 目标列表 |
| `nmap_*.xml` | nmap 扫描结果（XML 格式） |
| `masscan.lst` | masscan 扫描结果 |
| `httpx*.json` | httpx Web 指纹结果 |
| `whatweb*.json` | whatweb Web 指纹结果 |
| `nuclei.jsonl` | nuclei 漏洞检测结果 |
| `fscan.txt` | fscan 扫描结果 |
| `dirscan_*.txt` | 目录探测结果 |

### report.html 包含的内容

- 概览卡片：目标数、存活主机、开放端口、Web 服务、高中低危数量
- 工具安装状态表
- 开放端口 Top 10
- Web 资产表（URL、状态码、标题、Server、技术栈）
- 数据库暴露表
- 远程管理服务表
- 中间件识别表
- 风险详情表（等级、名称、资产、证据、修复建议）
- 资产画像（每个 IP 的完整端口和服务信息）
- 命令审计日志

---

## 风险规则一览

### 高危（HIGH）

| 端口 | 风险名称 | 修复建议 |
|------|---------|---------|
| 23 | Telnet 暴露 | 关闭 Telnet，改用 SSH |
| 6379 | Redis 服务暴露 | 限制访问来源，开启认证 |
| 27017 | MongoDB 暴露 | 开启认证，关闭未授权访问 |
| 9200 | Elasticsearch 暴露 | 开启认证，限制访问来源 |
| 2375 | Docker API 暴露 | 关闭未授权 API，启用 TLS |
| 6443 | Kubernetes API 暴露 | 限制来源，开启 RBAC |
| 7001/7002 | WebLogic 控制台暴露 | 限制访问，升级补丁 |
| 11211 | Memcached 暴露 | 绑定本地地址 |
| 5000 | Docker Registry 暴露 | 开启认证，限制访问 |
| 5900 | VNC 暴露 | 限制来源，启用强认证 |

### 中危（MEDIUM）

| 端口 | 风险名称 | 修复建议 |
|------|---------|---------|
| 445 | SMB 暴露 | 限制访问来源，检查匿名访问 |
| 3389 | RDP 暴露 | 限制来源 IP，启用 NLA |
| 3306 | MySQL 暴露 | 限制访问，禁用弱口令 |
| 5432 | PostgreSQL 暴露 | 限制访问，开启认证 |
| 1433 | MSSQL 暴露 | 限制访问，设置强密码 |
| 1521 | Oracle 暴露 | 限制访问，检查默认账号 |

### 低危（LOW）

| 端口 | 风险名称 | 修复建议 |
|------|---------|---------|
| 22 | SSH 开放 | 限制来源，禁用 root，密钥认证 |
| 21 | FTP 开放 | 避免明文传输，使用 SFTP |

### Web 应用风险

| 检测项 | 级别 | 说明 |
|--------|------|------|
| Jenkins 暴露 | Medium | Jenkins 管理面可访问 |
| Tomcat Manager 暴露 | Medium | 管理路径可见 |
| Spring Boot Actuator 暴露 | Medium | 敏感端点暴露 |
| Swagger UI 暴露 | Medium | 接口文档可访问 |
| Server 头版本泄露 | Low | 包含明确版本号 |
| 管理入口关键词暴露 | Low | 标题含 admin/login 等 |
| HTTP 明文登录 | Low | 登录页未启用 HTTPS |

### nuclei 模板检测

| 严重级别 | 报告中的映射 |
|---------|-------------|
| critical | High |
| high | High |
| medium | Medium |
| low | Low |
| info | Info |

---

## 自定义工具配置

编辑 `config/tools.yaml` 添加自定义扫描工具：

```yaml
custom_tools:
  nginx_check:
    enabled: true
    command: "python3 scripts/nginx_check.py -f {targets_file} -o {output_dir}/nginx_check.txt"
    description: "自定义 Nginx 检测脚本"
```

可用变量：

| 变量 | 说明 |
|------|------|
| `{targets_file}` | 所有目标文件路径 |
| `{web_targets_file}` | Web 目标文件路径 |
| `{output_dir}` | 输出目录路径 |
| `{log_dir}` | 日志目录路径 |

启用自定义工具：

```bash
python3 main.py -t 192.168.1.0/24 --mode normal --enable-custom
```

---

## 安全边界说明

### 允许的操作

- 资产发现（存活探测、端口扫描）
- 服务识别（版本检测、Web 指纹）
- 本地 nuclei 模板检测（排除危险标签）
- 非破坏性目录探测（小字典、低线程、不递归）
- 风险提示和修复建议
- 报告生成和命令审计

### 禁止的操作

- getshell、反弹 shell
- 木马后门
- 自动漏洞利用
- 暴力破解、弱口令爆破
- DoS/DDoS
- 破坏性 POC
- destructive、intrusive、dos、bruteforce 类型模板

### 授权要求

- deep 和 aggressive 模式需要添加 `--yes` 确认
- rate > 10000 需要添加 `--yes` 确认
- 使用前请确保已获得目标资产的书面授权

---

## 常见问题

### Q: 工具未安装会失败吗？

不会。程序会记录跳过原因并继续后续模块。例如未安装 masscan 时，aggressive 模式会跳过 masscan 直接用 nmap。

### Q: nuclei 扫描超时怎么办？

全量模板扫描可能需要几分钟到几十分钟。解决方案：

```bash
# 加大超时时间（单位：秒）
python3 main.py -t TARGET --mode aggressive --enable-nuclei --timeout 600 --yes
```

### Q: 扫描结果在哪里？

默认在 `output/` 目录。用 `-o` 指定其他目录：

```bash
python3 main.py -t TARGET --mode safe -o /tmp/scan_result
```

### Q: 如何只看计划执行的命令？

使用 `--dry-run`：

```bash
python3 main.py -t 192.168.1.0/24 --mode aggressive --full-port --dry-run --yes
```

结果写入 `output/commands_audit.txt`。真实执行时，原始 stdout/stderr 写入 `output/command_outputs/`。

### Q: 如何扫多个目标？

方式 1：命令行指定单个目标

```bash
python3 main.py -t 192.168.1.10 --mode safe
```

方式 2：文件批量导入（支持 IP、CIDR、URL、域名混合）

```bash
# targets.txt:
# 192.168.1.10
# 192.168.2.0/24
# http://10.0.0.1:8080
# intranet.local

python3 main.py -f targets.txt --mode normal
```

### Q: 如何自定义扫描端口？

```bash
# 指定端口
python3 main.py -t 192.168.1.0/24 -p 22,80,443,3306,6379 --mode normal

# 全端口
python3 main.py -t 192.168.1.0/24 --full-port --mode aggressive --yes

# 常见 top N 端口
python3 main.py -t 192.168.1.0/24 --top-ports 100 --mode normal
```

### Q: report.html 怎么查看？

直接用浏览器打开 `output/report.html`，它是单文件离线报告，不依赖外部资源。

### Q: 如何更新 nuclei 模板？

```bash
nuclei -update-templates
```

### Q: 扫描会产生大量流量吗？

取决于模式：

| 模式 | 流量强度 | 说明 |
|------|---------|------|
| safe | 低 | 只扫 100 端口，无漏洞检测 |
| normal | 中 | 扫 1000 端口 + 服务识别 |
| deep | 高 | 全端口 + 脚本识别 |
| aggressive | 很高 | masscan 高速发包 + 全端口 + nuclei + 目录扫描 |

建议在授权窗口内使用 aggressive 模式，避免触发 IDS/IPS 告警。

---

## 内网典型工作流

### 工作流 1：新接入网段资产摸排

```bash
# 第 1 步：快速摸排存活主机和常见服务
python3 main.py -t 10.10.0.0/16 --mode safe -o output/phase1_recon

# 第 2 步：对发现的存活主机做常规扫描
python3 main.py -f output/phase1_recon/alive_hosts.txt --mode normal -o output/phase2_normal

# 第 3 步：对 Web 服务做漏洞检测
python3 main.py -f output/phase2_recon/web_targets.txt --mode aggressive \
  --enable-nuclei --nuclei-templates ~/.local/nuclei-templates \
  --enable-dirscan --yes -o output/phase3_vuln
```

### 工作流 2：定期安全巡检

```bash
# 每周执行一次常规巡检
python3 main.py -f targets.txt --mode normal -o output/weekly_$(date +%Y%m%d)
```

### 工作流 3：渗透测试前信息收集

```bash
# 全面信息收集
python3 main.py -t 192.168.1.0/24 --mode aggressive \
  --full-port \
  --rate 5000 \
  --web-deep \
  --enable-nuclei \
  --nuclei-templates ~/.local/nuclei-templates \
  --enable-dirscan \
  --enable-fscan \
  --yes \
  -o output/pentest_recon
```

### 工作流 4：报告归档

```bash
# 扫描结果自动包含时间戳目录
OUT="output/audit_$(date +%Y%m%d_%H%M%S)"
python3 main.py -f targets.txt --mode normal -o "$OUT"

# HTML 报告可直接发给相关人员
ls "$OUT/report.html"
```

---

## 项目结构

```text
AssetScan-Orchestrator/
├── main.py                    # 入口文件
├── config/
│   ├── settings.yaml          # 全局配置（Web 端口列表等）
│   └── tools.yaml             # 自定义工具配置
├── core/
│   ├── orchestrator.py        # 主编排器
│   ├── runner.py              # 命令执行器
│   ├── command_builder.py     # 命令构建工具
│   ├── target_parser.py       # 目标解析和分类
│   ├── tool_check.py          # 工具安装检测
│   ├── fingerprint_engine.py  # 资产聚合和分类
│   └── risk_engine.py         # 风险规则引擎
├── modules/                   # 各工具执行模块
│   ├── nmap_runner.py
│   ├── masscan_runner.py
│   ├── fping_runner.py
│   ├── httpx_runner.py
│   ├── whatweb_runner.py
│   ├── nuclei_runner.py
│   ├── fscan_runner.py
│   ├── dirscan_runner.py
│   └── custom_runner.py
├── parsers/                   # 各工具输出解析器
│   ├── nmap_parser.py
│   ├── masscan_parser.py
│   ├── httpx_parser.py
│   ├── whatweb_parser.py
│   ├── nuclei_parser.py
│   ├── fscan_parser.py
│   └── dirscan_parser.py
├── report/                    # 报告生成
│   ├── json_report.py
│   ├── text_report.py
│   └── html_report.py
├── utils/                     # 工具函数
│   ├── file_utils.py
│   ├── logger.py
│   ├── console.py
│   └── time_utils.py
├── scripts/                   # 自定义脚本
│   └── nginx_check.py
├── tests/                     # 单元测试
│   └── test_core_behaviors.py
├── examples/                  # 示例文件
│   └── targets.txt
├── wordlists/                 # 字典文件
│   └── small_dirs.txt
├── output/                    # 扫描输出（gitignore）
└── logs/                      # 运行日志（gitignore）
```

---

## 合法授权声明

本项目仅用于合法授权的内网安全评估、安全巡检和资产管理。使用者必须确保目标资产属于本人或已获得明确书面授权。任何未授权扫描、攻击、破坏、数据获取或规避访问控制的行为均与本项目无关。
