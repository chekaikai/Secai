"""内置网络扫描引擎：TCP 端口扫描 + 服务指纹识别 + 基础漏洞知识匹配。"""

import asyncio
import re
import socket

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5601, 5900,
    6379, 7001, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 10000, 11211,
    15672, 27017, 27018,
]

PORT_DEFAULT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
    5432: "postgresql", 6379: "redis", 27017: "mongodb", 9200: "elasticsearch",
    2375: "docker", 3389: "rdp", 11211: "memcached", 1433: "mssql",
    8080: "http-proxy", 8443: "https-alt", 9090: "prometheus",
}

BANNER_PATTERNS = [
    (re.compile(r"SSH-2\.0-(OpenSSH[\w\._\-]*)", re.I), "ssh", None),
    (re.compile(r"SSH-\d\.\d-(SSH[\w\._\-]*)", re.I), "ssh", None),
    (re.compile(r"220[-\s].*FTP", re.I), "ftp", None),
    (re.compile(r"220[-\s].*SMTP", re.I), "smtp", None),
    # 先匹配 Server 头（HTTP 响应行之后才出现，必须放在状态行规则之前）
    (re.compile(r"Server:\s*([\w\./\-]+)", re.I), "server", None),
    (re.compile(r"^HTTP/1\.[01]", re.I), "http", None),
    (re.compile(r"Redis server", re.I), "redis", None),
    # MySQL 握手包：协议版本 \x0a 后跟 null 结尾的服务器版本字符串（如 5.7.40）
    (re.compile(r"\x0a(\d+\.\d+\.\d+)"), "mysql", None),
    (re.compile(r"MySQL", re.I), "mysql", None),
    (re.compile(r"PostgreSQL", re.I), "postgresql", None),
    (re.compile(r"MongoDB", re.I), "mongodb", None),
]

# 简化漏洞知识库：按服务指纹版本匹配已知漏洞
VULN_DB = [
    {
        "service": "nginx",
        "regex": re.compile(r"nginx/(\d+)\.(\d+)\.(\d+)"),
        "min_bad": (1, 21, 0),
        "cve": "CVE-2021-23017",
        "title": "nginx 存在 DNS 解析器越界写入漏洞",
        "severity": "high", "cvss": 8.1,
        "solution": "升级 nginx 至 1.21.0 及以上版本",
    },
    {
        "service": "mysql",
        "regex": re.compile(r"^(\d+)\.(\d+)\.(\d+)"),
        "min_bad": (8, 0, 34),  # CVE-2023-22065 于 8.0.34 修复；5.x/8.0.34 以下视为过期
        "cve": "CVE-2023-22065",
        "title": "MySQL 版本过低存在已知漏洞",
        "severity": "medium", "cvss": 6.5,
        "solution": "升级 MySQL 至 8.0.34+ 及以上版本，并限制远程 root 访问、禁用 OLD_PASSWORDS",
    },
    {
        "service": "ssh",
        "regex": re.compile(r"OpenSSH[_\s/](\d+)\.(\d+)(?:\.(\d+))?", re.I),
        "min_bad": (9, 5, 0),
        "cve": "CVE-2024-6387",
        "title": "OpenSSH regreSSHion 远程代码执行漏洞",
        "severity": "critical", "cvss": 9.8,
        "solution": "升级 OpenSSH 至 9.8p1 及以上版本",
    },
    {
        "service": "Apache",
        "regex": re.compile(r"Apache[/\s](\d+)\.(\d+)\.(\d+)"),
        "min_bad": (2, 4, 50),
        "cve": "CVE-2021-41773",
        "title": "Apache HTTP Server 路径穿越漏洞",
        "severity": "high", "cvss": 7.5,
        "solution": "升级 Apache 至 2.4.50 及以上并修复配置",
    },
]

SERVICE_RISK_NOTES = {
    "ssh": "SSH 服务对外开放，建议限制来源 IP 并禁用口令登录",
    "redis": "Redis 服务对外开放，存在未授权访问风险",
    "mysql": "MySQL 服务对外开放，需检查访问控制",
    "mongodb": "MongoDB 服务对外开放，存在未授权访问风险",
    "docker": "Docker API 端口对外开放，存在容器逃逸风险",
    "elasticsearch": "Elasticsearch 服务对外开放，存在未授权访问风险",
    "ftp": "FTP 服务明文传输，建议更换为 SFTP",
    "telnet": "Telnet 明文传输协议，建议禁用",
}


def _cmp_ver(a, b):
    return (a > b) - (a < b)


def parse_ports(value):
    """解析端口配置：支持 '22'、'22,80,443'、'1-1024'、'22,8000-8100' 等格式。"""
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return sorted({int(p) for p in value if str(p).strip().isdigit()})
    text = str(value).strip()
    if not text or text.lower() in ("all", "top", "default"):
        return None
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, _, end = part.partition("-")
            if start.strip().isdigit() and end.strip().isdigit():
                lo, hi = int(start), int(end)
                if lo > hi:
                    lo, hi = hi, lo
                # 防止超大范围拖垮扫描，上限 4096 个端口
                if hi - lo + 1 <= 4096:
                    ports.update(range(lo, hi + 1))
        elif part.isdigit():
            ports.add(int(part))
    return sorted(ports) or None


async def _check_port(host, port, timeout):
    """异步 TCP connect 检测端口是否开放，并抓取服务 banner。"""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except Exception:
        return None
    banner = None
    try:
        if port in (80, 443, 8080, 8081, 8443, 8888, 5000, 7001, 9000):
            # HTTP 类服务必须发送合法 HTTP 请求才会响应
            request = b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % str(host).encode()
            writer.write(request)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=3)
        else:
            writer.write(b"\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=1.5)
        if data:
            banner = data[:2048].decode("utf-8", errors="ignore").strip()
    except Exception:
        pass
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    return banner


def fingerprint(port, banner):
    service_name = None
    version = None
    if banner:
        for pattern, svc, _ in BANNER_PATTERNS:
            m = pattern.search(banner)
            if m:
                service_name = svc
                version = m.group(1) if m.lastindex else None
                if svc == "server":
                    # Server: nginx/1.18.0 -> 产品名 + 版本
                    parts = (version or "").split("/", 1)
                    if len(parts) == 2 and parts[0].lower() in (
                            "nginx", "apache", "iis", "tomcat", "openresty", "lighttpd"):
                        service_name = parts[0]
                        version = parts[1]
                    else:
                        # Server 头无版本信息，退回端口默认服务
                        service_name = PORT_DEFAULT_SERVICE.get(port) or "http"
                        version = version or None
                elif svc == "http":
                    # 命中 HTTP 状态行（Server 头缺失时）：从 banner 全文找 nginx/Apache 版本
                    product = re.search(r"(nginx|Apache|OpenResty|lighttpd)/(\d+[\w\.\-]*)", banner, re.I)
                    if product:
                        service_name = product.group(1)
                        version = product.group(2)
                    else:
                        version = None
                break
    if not service_name:
        service_name = PORT_DEFAULT_SERVICE.get(port, "unknown")
    return {"port": port, "protocol": "tcp", "service_name": service_name,
            "version": version or "", "banner": (banner or "")[:500]}


def match_vulns(service):
    findings = []
    svc_name = (service["service_name"] or "").lower()
    version = service["version"] or ""
    # 版本匹配源：优先 version 字段，其次完整 banner（Server 头可能在 banner 中）
    match_sources = [version, service.get("banner") or ""]
    for rule in VULN_DB:
        if svc_name != rule["service"].lower():
            continue
        matched = False
        for source in match_sources:
            if not source:
                continue
            m = rule["regex"].search(source)
            if m:
                ver_tuple = tuple(int(g) if g else 0 for g in m.groups())
                if _cmp_ver(ver_tuple, rule["min_bad"]) < 0:
                    findings.append({
                        "title": rule["title"],
                        "severity": rule["severity"],
                        "cvss_score": rule["cvss"],
                        "cve_id": rule["cve"],
                        "affected_component": f"{svc_name} {m.group(0)}",
                        "evidence": f"端口 {service['port']} 服务指纹 {m.group(0)}",
                        "solution": rule["solution"],
                    })
                matched = True
                break
        if not matched and version:
            # 有版本但无法解析具体版本号：提示人工核查
            findings.append({
                "title": f"{rule['service']} 服务版本待核查",
                "severity": "low", "cvss_score": 1.0, "cve_id": None,
                "affected_component": f"{svc_name} {version}",
                "evidence": f"端口 {service['port']} 检测到 {svc_name}，版本信息 {version} 需人工确认是否受 {rule['cve']} 影响",
                "solution": rule["solution"],
            })
    if svc_name in SERVICE_RISK_NOTES and service["port"] in PORT_DEFAULT_SERVICE:
        findings.append({
            "title": f"{svc_name} 服务对外开放 (端口 {service['port']})",
            "severity": "medium" if svc_name in ("redis", "mongodb", "docker") else "low",
            "cvss_score": 5.0 if svc_name in ("redis", "mongodb", "docker") else 2.0,
            "cve_id": None,
            "affected_component": f"{svc_name}/{version}" if version else svc_name,
            "evidence": f"端口 {service['port']} 检测到 {svc_name} 服务",
            "solution": SERVICE_RISK_NOTES[svc_name],
        })
    return findings


def infer_os(services):
    """根据开放端口与服务指纹推断操作系统。"""
    svc_names = {s["service_name"].lower() for s in services}
    banners = " ".join(s.get("banner", "") or "" for s in services)
    # 明确指纹优先
    if re.search(r"Microsoft-IIS", banners, re.I) or "microsoft" in banners.lower():
        return "Windows"
    if re.search(r"SSH-2\.0-OpenSSH", banners, re.I):
        return "Linux/Unix"
    if re.search(r"Apache", banners, re.I) or re.search(r"nginx", banners, re.I):
        return "Linux/Unix"
    # 端口组合推断
    if svc_names & {"rdp", "smb", "mssql", "netbios"}:
        return "Windows"
    if svc_names & {"ssh", "mysql", "postgresql", "redis", "mongodb", "docker", "prometheus", "elasticsearch"}:
        return "Linux/Unix"
    return None


class BuiltinPortScanner(ScannerPlugin):
    name = "builtin_port"
    scan_type = "network"
    description = "内置 TCP 端口扫描与服务指纹识别引擎"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        if not host:
            return build_result(self.name, self.scan_type, str(target), error="缺少目标地址")
        ports = parse_ports(config.get("ports")) or TOP_PORTS
        timeout = float(config.get("timeout", 3))
        # 策略超时是整体预算，单端口探测超时取 min(配置, 3s)，避免 600s 卡死
        timeout = min(timeout, 3.0)

        loop = asyncio.new_event_loop()
        try:
            async def _run_all():
                return await asyncio.gather(*[_check_port(host, p, timeout) for p in ports])
            banners = loop.run_until_complete(_run_all())
        finally:
            loop.close()

        services = []
        findings = []
        open_ports = [(ports[i], banners[i]) for i in range(len(ports)) if banners[i] is not None]
        for port, banner in open_ports:
            service = fingerprint(port, banner)
            services.append(service)
            findings.extend(match_vulns(service))

        os_info = infer_os(services)
        if not services:
            return build_result(self.name, self.scan_type, host,
                                services=[], findings=[], error=None)
        return build_result(self.name, self.scan_type, host,
                            services=services, findings=findings,
                            os_info=os_info)


registry.register(BuiltinPortScanner())
