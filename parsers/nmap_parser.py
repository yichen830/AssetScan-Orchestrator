import logging
from pathlib import Path
from typing import List
import xml.etree.ElementTree as ET

logger = logging.getLogger("assetscan")


def parse_nmap_xml(path: Path) -> List[dict]:
    if not path or not path.exists() or path.stat().st_size == 0:
        return []
    rows: List[dict] = []
    try:
        root = ET.parse(path).getroot()
        for host in root.findall("host"):
            addr_el = host.find("address")
            host_ip = addr_el.get("addr") if addr_el is not None else ""
            hostnames = [h.get("name", "") for h in host.findall("./hostnames/hostname") if h.get("name")]
            for port in host.findall("./ports/port"):
                state_el = port.find("state")
                service_el = port.find("service")
                rows.append({
                    "host": host_ip,
                    "hostnames": hostnames,
                    "port": int(port.get("portid", "0")),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state_el.get("state", "") if state_el is not None else "",
                    "service": service_el.get("name", "") if service_el is not None else "",
                    "product": service_el.get("product", "") if service_el is not None else "",
                    "version": service_el.get("version", "") if service_el is not None else "",
                    "extrainfo": service_el.get("extrainfo", "") if service_el is not None else "",
                })
    except Exception as exc:
        logger.warning("nmap XML 解析失败 %s: %s", path, exc)
    return rows

