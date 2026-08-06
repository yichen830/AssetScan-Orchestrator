import json
import logging
import re
from pathlib import Path
from typing import List

logger = logging.getLogger("assetscan")

LINE_RE = re.compile(r"^\[(?P<template>[^\]]+)\]\s+\[(?P<proto>[^\]]+)\]\s+\[(?P<severity>[^\]]+)\]\s+(?P<url>\S+)(?:\s+\[(?P<matcher>[^\]]+)\])?")


def parse_nuclei(path: Path) -> List[dict]:
    if not path or not path.exists():
        return []
    rows: List[dict] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("{"):
                row = _parse_jsonl_line(stripped)
                if row:
                    rows.append(row)
                continue
            m = LINE_RE.search(stripped)
            if m:
                rows.append({
                    "template": m.group("template"),
                    "severity": m.group("severity"),
                    "url": m.group("url"),
                    "matcher": m.group("matcher") or "",
                    "evidence": stripped,
                })
    except Exception as exc:
        logger.warning("nuclei 解析失败 %s: %s", path, exc)
    return rows


def _parse_jsonl_line(line: str) -> dict:
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        return {}
    info = item.get("info") if isinstance(item.get("info"), dict) else {}
    extracted = item.get("extracted-results") or item.get("extracted_results") or []
    if isinstance(extracted, list):
        extracted_text = ", ".join(map(str, extracted))
    else:
        extracted_text = str(extracted or "")
    evidence_parts = [
        str(info.get("name") or item.get("template-id") or item.get("template") or ""),
        str(item.get("matcher-name") or item.get("matcher_name") or ""),
        extracted_text,
    ]
    return {
        "template": item.get("template-id") or item.get("template") or item.get("template-path") or "",
        "severity": info.get("severity") or item.get("severity") or "info",
        "url": item.get("matched-at") or item.get("matched") or item.get("host") or item.get("url") or "",
        "matcher": item.get("matcher-name") or item.get("matcher_name") or "",
        "evidence": " | ".join(part for part in evidence_parts if part),
    }
