import re
from typing import List


class RiskEngine:
    HIGH_PORTS = {
        23: ("Telnet 暴露", "关闭 Telnet，改用 SSH。"),
        6379: ("Redis 服务暴露", "限制 Redis 访问来源，开启认证，禁止公网或非可信网段访问。"),
        27017: ("MongoDB 暴露", "开启认证，限制访问来源，关闭未授权访问。"),
        9200: ("Elasticsearch 暴露", "开启认证，限制访问来源，避免敏感索引暴露。"),
        2375: ("Docker API 暴露", "关闭未授权 Docker API，启用 TLS 认证。"),
        6443: ("Kubernetes API 暴露", "限制访问来源，开启认证授权，检查 RBAC。"),
        7001: ("WebLogic 控制台暴露", "限制控制台访问来源，及时升级补丁，关闭不必要控制台。"),
        7002: ("WebLogic 控制台暴露", "限制控制台访问来源，及时升级补丁，关闭不必要控制台。"),
        11211: ("Memcached 暴露", "绑定本地地址或限制访问来源。"),
        5000: ("Docker Registry 暴露", "开启认证，限制访问来源，避免镜像泄露。"),
        5900: ("VNC 暴露", "限制访问来源，启用强认证，避免暴露到非可信网络。"),
    }
    MEDIUM_PORTS = {
        445: ("SMB 暴露", "限制访问来源，关闭不必要共享，检查匿名访问。"),
        3389: ("RDP 暴露", "限制来源 IP，启用网络级认证，开启登录审计。"),
        3306: ("MySQL 暴露", "限制访问来源，禁用弱口令，最小权限。"),
        5432: ("PostgreSQL 暴露", "限制访问来源，开启认证和访问控制。"),
        1433: ("MSSQL 暴露", "限制访问来源，关闭 sa 或设置强密码。"),
        1521: ("Oracle 暴露", "限制访问来源，检查默认账号和补丁。"),
    }
    LOW_PORTS = {
        22: ("SSH 开放", "限制来源 IP，禁用 root 登录，使用密钥认证。"),
        21: ("FTP 开放", "避免明文传输，使用 SFTP。"),
    }

    def evaluate(self, assets: List[dict], nuclei_results: List[dict]) -> List[dict]:
        risks: List[dict] = []
        for asset in assets:
            ip = asset.get("ip", "")
            for port in asset.get("open_ports", []):
                p = int(port.get("port") or 0)
                evidence = f"{p}/{port.get('protocol', 'tcp')} {port.get('state', '')} {port.get('service', '')} {port.get('product', '')}".strip()
                if p in self.HIGH_PORTS:
                    name, rec = self.HIGH_PORTS[p]
                    risks.append(self._risk(name, "High", f"{ip}:{p}", evidence, f"{name}，可能存在未授权访问或管理面暴露风险。", rec))
                elif p in self.MEDIUM_PORTS:
                    name, rec = self.MEDIUM_PORTS[p]
                    risks.append(self._risk(name, "Medium", f"{ip}:{p}", evidence, f"{name}，建议确认是否只对可信网段开放。", rec))
                elif p in self.LOW_PORTS:
                    name, rec = self.LOW_PORTS[p]
                    risks.append(self._risk(name, "Low", f"{ip}:{p}", evidence, f"{name}，属于常见开放服务，需结合访问控制评估。", rec))
            for web in asset.get("web_apps", []):
                text = f"{web.get('url', '')} {web.get('title', '')} {web.get('server', '')} {' '.join(map(str, web.get('tech', [])))}"
                lower = text.lower()
                if "jenkins" in lower:
                    risks.append(self._risk("Jenkins 暴露", "Medium", web.get("url", ip), text, "Jenkins 管理面可访问。", "开启认证，限制管理后台访问，关闭匿名构建。"))
                if "tomcat manager" in lower:
                    risks.append(self._risk("Tomcat Manager 疑似暴露", "Medium", web.get("url", ip), text, "Tomcat Manager 路径或标题可见。", "限制管理路径访问，删除默认账号，修改弱密码。"))
                if "actuator" in lower:
                    risks.append(self._risk("Spring Boot Actuator 疑似暴露", "Medium", web.get("url", ip), text, "Actuator 相关入口疑似暴露。", "关闭敏感端点，限制访问来源。"))
                if "swagger" in lower:
                    risks.append(self._risk("Swagger UI 暴露", "Medium", web.get("url", ip), text, "接口文档入口可访问。", "生产环境关闭接口文档或限制访问。"))
                if re.search(r"(nginx|apache|iis|tomcat)/?\s*\d+(\.\d+)?", str(web.get("server", "")), re.I):
                    risks.append(self._risk("Server 头泄露", "Low", web.get("url", ip), web.get("server", ""), "Server 头包含明确版本号。", "隐藏或减少版本信息暴露。"))
                if re.search(r"(管理后台|管理页面|admin\s*(panel|console|dashboard)|login\s*(page|portal)?)", text, re.I):
                    risks.append(self._risk("Web 标题暴露系统名称", "Low", web.get("url", ip), text, "标题或 URL 包含管理入口关键词。", "减少敏感系统标识暴露。"))
                if str(web.get("url", "")).startswith("http://") and "login" in lower:
                    risks.append(self._risk("HTTP 明文服务", "Low", web.get("url", ip), text, "HTTP 登录页面可能明文传输凭据。", "启用 HTTPS。"))
        for row in nuclei_results:
            sev = str(row.get("severity", "info")).lower()
            level = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low"}.get(sev, "Info")
            risks.append(self._risk(f"nuclei 命中：{row.get('template')}", level, row.get("url", ""), row.get("evidence", ""), "nuclei 本地模板命中，结果需要人工复核。", "结合业务和版本信息人工确认，按模板建议修复。"))
        return risks

    @staticmethod
    def _risk(name, level, asset, evidence, description, recommendation):
        return {"name": name, "level": level, "asset": asset, "evidence": evidence, "description": description, "recommendation": recommendation}

