from collections import Counter
from html import escape
from pathlib import Path


def _cell(value):
    if isinstance(value, list):
        value = ", ".join(map(str, value))
    return escape(str(value or ""))


def write_html_report(result: dict, output_dir: Path) -> Path:
    summary = result.get("summary", {})
    ports = Counter()
    for asset in result.get("assets", []):
        for p in asset.get("open_ports", []):
            ports[str(p.get("port"))] += 1
    cards = "".join(f"<div class='card'><b>{k}</b><span>{v}</span></div>" for k, v in [
        ("目标数", summary.get("target_count", 0)), ("存活主机", summary.get("alive_host_count", 0)), ("开放端口", summary.get("open_port_count", 0)),
        ("Web 服务", summary.get("web_service_count", 0)), ("高危", summary.get("high_risk_count", 0)), ("中危", summary.get("medium_risk_count", 0)), ("低危", summary.get("low_risk_count", 0)),
    ])
    tool_rows = "".join(f"<tr><td>{_cell(k)}</td><td>{'已安装' if v.get('installed') else '未安装'}</td><td>{_cell(v.get('path'))}</td></tr>" for k, v in result.get("tool_status", {}).items())
    state_rows = "".join(
        f"<tr><td>{_cell(name)}</td><td>{_cell(record.get('status'))}</td><td>{_cell(record.get('returncode'))}</td><td>{_cell(record.get('duration'))}</td><td>{_cell(record.get('output_files'))}</td></tr>"
        for name, record in result.get("scan_state", {}).get("modules", {}).items()
    )
    risk_rows = "".join(f"<tr><td class='{r.get('level','Info').lower()}'>{_cell(r.get('level'))}</td><td>{_cell(r.get('name'))}</td><td>{_cell(r.get('asset'))}</td><td>{_cell(r.get('evidence'))}</td><td>{_cell(r.get('recommendation'))}</td></tr>" for r in result.get("risks", []))
    web_rows, db_rows, remote_rows, middleware_rows, asset_blocks = "", "", "", "", ""
    for asset in result.get("assets", []):
        ip = asset.get("ip", "")
        for web in asset.get("web_apps", []):
            web_rows += f"<tr><td>{_cell(ip)}</td><td>{_cell(web.get('url'))}</td><td>{_cell(web.get('status_code'))}</td><td>{_cell(web.get('title'))}</td><td>{_cell(web.get('server'))}</td><td>{_cell(web.get('tech'))}</td></tr>"
        for item in asset.get("databases", []):
            db_rows += f"<tr><td>{_cell(ip)}</td><td>{_cell(item)}</td></tr>"
        for item in asset.get("remote_services", []):
            remote_rows += f"<tr><td>{_cell(ip)}</td><td>{_cell(item)}</td></tr>"
        for item in asset.get("middlewares", []):
            middleware_rows += f"<tr><td>{_cell(ip)}</td><td>{_cell(item)}</td></tr>"
        port_lines = "".join(f"<li>{_cell(p.get('port'))}/{_cell(p.get('protocol'))} {_cell(p.get('service'))} {_cell(p.get('product'))} {_cell(p.get('version'))}</li>" for p in asset.get("open_ports", []))
        asset_blocks += f"<section class='panel'><h3>{_cell(ip)}</h3><p>主机名：{_cell(asset.get('hostnames'))}</p><ul>{port_lines}</ul></section>"
    command_blocks = "".join(f"<pre>{escape(str(c))}</pre>" for c in result.get("commands", []))
    top_ports = "".join(f"<tr><td>{_cell(k)}</td><td>{v}</td></tr>" for k, v in ports.most_common(10))
    html = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>AssetScan-Orchestrator 报告</title>
<style>
body{{font-family:Arial,'Microsoft YaHei',sans-serif;background:#fff;color:#20242a;margin:0}}header{{padding:28px 36px;background:#f5f7fb;border-bottom:1px solid #e5e8ef}}main{{padding:24px 36px}}h1{{margin:0 0 8px}}h2{{margin-top:28px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}}.card,.panel{{border:1px solid #e5e8ef;border-radius:8px;padding:14px;background:#fff}}.card span{{display:block;font-size:28px;margin-top:8px}}table{{width:100%;border-collapse:collapse;background:#fff}}th,td{{border:1px solid #e5e8ef;padding:8px;text-align:left;vertical-align:top}}th{{background:#f5f7fb}}.high{{color:#b42318;font-weight:bold}}.medium{{color:#b54708;font-weight:bold}}.low{{color:#175cd3;font-weight:bold}}.info{{color:#667085;font-weight:bold}}pre{{white-space:pre-wrap;background:#f8fafc;border:1px solid #e5e8ef;padding:10px;border-radius:6px}}</style></head>
<body><header><h1>AssetScan-Orchestrator 离线资产自动扫描编排平台</h1><p>目标：{_cell(result['scan_info'].get('target'))} ｜ 模式：{_cell(result['scan_info'].get('mode'))} ｜ 时间：{_cell(result['scan_info'].get('scan_time'))}</p><p>合法授权声明：本报告仅用于授权内网安全评估、资产摸排与安全巡检，禁止用于未授权目标。</p></header><main>
<div class="grid">{cards}</div>
<h2>任务状态</h2><table><tr><th>模块</th><th>状态</th><th>返回码</th><th>耗时</th><th>输出文件</th></tr>{state_rows}</table>
<h2>工具安装状态</h2><table><tr><th>工具</th><th>状态</th><th>路径</th></tr>{tool_rows}</table>
<h2>开放端口 Top 10</h2><table><tr><th>端口</th><th>数量</th></tr>{top_ports}</table>
<h2>Web 资产</h2><table><tr><th>主机</th><th>URL</th><th>状态</th><th>标题</th><th>Server</th><th>技术</th></tr>{web_rows}</table>
<h2>数据库暴露</h2><table><tr><th>主机</th><th>类型</th></tr>{db_rows}</table>
<h2>远程管理服务</h2><table><tr><th>主机</th><th>服务</th></tr>{remote_rows}</table>
<h2>中间件识别</h2><table><tr><th>主机</th><th>中间件</th></tr>{middleware_rows}</table>
<h2>风险详情</h2><table><tr><th>等级</th><th>名称</th><th>资产</th><th>证据</th><th>建议</th></tr>{risk_rows}</table>
<h2>资产画像</h2>{asset_blocks}
<h2>命令审计</h2>{command_blocks}</main></body></html>"""
    path = output_dir / "report.html"
    path.write_text(html, encoding="utf-8")
    return path
