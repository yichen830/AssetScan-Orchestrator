from collections import defaultdict
from typing import Dict, List
from urllib.parse import urlparse


DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached"}
REMOTE_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 445: "SMB", 5985: "WinRM", 5986: "WinRM"}
MIDDLEWARE_KEYWORDS = ["nginx", "apache", "tomcat", "iis", "weblogic", "jboss", "spring boot", "jenkins", "grafana", "kibana", "nacos", "docker", "kubernetes"]


def build_web_targets(parsed_targets: Dict[str, List[str]], nmap_ports: List[dict], masscan_ports: List[dict], web_ports: List[int]) -> List[str]:
    urls = set(parsed_targets.get("web", []))
    for domain in parsed_targets.get("domains", []):
        urls.add(domain)
    for row in list(nmap_ports) + list(masscan_ports):
        port = int(row.get("port", 0))
        host = row.get("host")
        if host and port in web_ports:
            proto = "https" if port in {443, 8443, 9443} else "http"
            suffix = "" if (proto == "http" and port == 80) or (proto == "https" and port == 443) else f":{port}"
            urls.add(f"{proto}://{host}{suffix}")
    return sorted(urls)


def aggregate_assets(nmap_rows: List[dict], httpx_rows: List[dict], whatweb_rows: List[dict], nuclei_rows: List[dict], fscan_rows: List[dict], dir_rows: List[dict]) -> List[dict]:
    assets: Dict[str, dict] = defaultdict(lambda: {"ip": "", "hostnames": [], "open_ports": [], "web_apps": [], "middlewares": [], "databases": [], "remote_services": [], "risks": [], "evidence": []})
    for row in nmap_rows:
        ip = row.get("host", "")
        if not ip:
            continue
        asset = assets[ip]
        asset["ip"] = ip
        asset["hostnames"] = sorted(set(asset["hostnames"] + row.get("hostnames", [])))
        asset["open_ports"].append({k: row.get(k) for k in ["port", "protocol", "service", "product", "version", "state", "extrainfo"]})
    for row in fscan_rows:
        ip = row.get("host", "")
        if ip:
            assets[ip]["ip"] = ip
            assets[ip]["open_ports"].append({"port": row.get("port"), "protocol": "tcp", "service": row.get("service"), "product": "", "version": "", "state": "open"})
            assets[ip]["evidence"].append(row.get("banner", ""))
    whatweb_by_url = {w.get("url"): w for w in whatweb_rows}
    for row in httpx_rows:
        host = row.get("ip") or row.get("host") or urlparse(row.get("url", "")).hostname or row.get("url", "")
        asset = assets[host]
        asset["ip"] = host
        web = {
            "url": row.get("url"),
            "status_code": row.get("status_code"),
            "title": row.get("title"),
            "server": row.get("webserver"),
            "tech": row.get("tech") or [],
        }
        if row.get("url") in whatweb_by_url:
            web["whatweb"] = whatweb_by_url[row.get("url")].get("plugins", [])
        asset["web_apps"].append(web)
    for asset in assets.values():
        _classify_asset(asset)
    return sorted(assets.values(), key=lambda x: x.get("ip", ""))


def _classify_asset(asset: dict) -> None:
    middleware = set()
    for port in asset["open_ports"]:
        p = int(port.get("port") or 0)
        service_text = " ".join(str(port.get(k, "")) for k in ["service", "product", "version", "extrainfo"]).lower()
        if p in DB_PORTS:
            asset["databases"].append(DB_PORTS[p])
        if p in REMOTE_PORTS:
            asset["remote_services"].append(REMOTE_PORTS[p])
        for key in MIDDLEWARE_KEYWORDS:
            if key in service_text:
                middleware.add(key.title())
    for web in asset["web_apps"]:
        text = " ".join([str(web.get("server", "")), str(web.get("title", "")), " ".join(map(str, web.get("tech", [])))]).lower()
        for key in MIDDLEWARE_KEYWORDS:
            if key in text:
                middleware.add(key.title())
    asset["middlewares"] = sorted(middleware)
    asset["databases"] = sorted(set(asset["databases"]))
    asset["remote_services"] = sorted(set(asset["remote_services"]))
