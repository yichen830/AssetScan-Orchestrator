#!/usr/bin/env python3
import argparse
import ssl
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlparse


PORTS = [(80, "http"), (443, "https"), (8080, "http"), (8443, "https")]


def load_targets(path: Path):
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            yield value


def request(host: str, port: int, scheme: str) -> str:
    try:
        if scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = HTTPSConnection(host, port, timeout=3, context=ctx)
        else:
            conn = HTTPConnection(host, port, timeout=3)
        conn.request("GET", "/", headers={"User-Agent": "AssetScan-Orchestrator"})
        resp = conn.getresponse()
        body = resp.read(2048).decode("utf-8", errors="ignore").lower()
        server = resp.getheader("Server", "")
        conn.close()
        if "nginx" in server.lower() or "nginx" in body:
            return f"{scheme}://{host}:{port} possible_nginx status={resp.status} server={server}"
    except Exception:
        return ""
    return ""


def main():
    parser = argparse.ArgumentParser(description="安全 Nginx 指纹检测脚本")
    parser.add_argument("-f", "--file", required=True)
    parser.add_argument("-o", "--output", required=True)
    args = parser.parse_args()
    results = []
    for target in load_targets(Path(args.file)):
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = parsed.hostname or target
        if parsed.port:
            results.append(request(host, parsed.port, parsed.scheme or "http"))
        else:
            for port, scheme in PORTS:
                results.append(request(host, port, scheme))
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text("\n".join(x for x in results if x) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

