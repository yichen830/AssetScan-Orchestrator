from pathlib import Path


def write_text_report(result: dict, output_dir: Path) -> Path:
    s = result["summary"]
    high = [r for r in result.get("risks", []) if r.get("level") == "High"]
    lines = [
        "AssetScan-Orchestrator 扫描摘要",
        "=" * 40,
        f"扫描时间: {result['scan_info'].get('scan_time')}",
        f"结束时间: {result['scan_info'].get('end_time')}",
        f"目标: {result['scan_info'].get('target')}",
        f"模式: {result['scan_info'].get('mode')}",
        f"存活主机数量: {s.get('alive_host_count')}",
        f"开放端口数量: {s.get('open_port_count')}",
        f"Web 服务数量: {s.get('web_service_count')}",
        f"高危数量: {s.get('high_risk_count')}",
        f"中危数量: {s.get('medium_risk_count')}",
        f"低危数量: {s.get('low_risk_count')}",
        "",
        "高危资产列表:",
    ]
    lines += [f"- {r['asset']} {r['name']}" for r in high] if high else ["- 无"]
    lines += ["", "建议优先处理项:"]
    lines += [f"- {r['asset']}: {r['recommendation']}" for r in high[:10]] if high else ["- 暂无高危风险，继续关注中低危暴露面。"]
    modules = result.get("scan_state", {}).get("modules", {})
    if modules:
        failed = [name for name, record in modules.items() if record.get("status") == "failed"]
        skipped = [name for name, record in modules.items() if record.get("status") == "skipped"]
        lines += ["", "任务状态:"]
        lines += [f"- 跳过模块: {', '.join(skipped)}"] if skipped else ["- 跳过模块: 无"]
        lines += [f"- 失败模块: {', '.join(failed)}"] if failed else ["- 失败模块: 无"]
    path = output_dir / "summary.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
