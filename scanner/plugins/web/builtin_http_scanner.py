"""内置 Web 扫描引擎：HTTP 指纹采集、安全响应头检测、敏感路径探测。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry

MISSING_HEADER_RULES = [
    ("X-Frame-Options", "缺少点击劫持防护头，页面可能被嵌入恶意 iframe", "low"),
    ("Content-Security-Policy", "缺少 CSP 策略，存在 XSS 防护不足风险", "medium"),
    ("Strict-Transport-Security", "缺少 HSTS 头，TLS 连接存在降级风险", "medium"),
    ("X-Content-Type-Options", "缺少 X-Content-Type-Options 头，存在 MIME 嗅探风险", "low"),
    ("Referrer-Policy", "缺少 Referrer-Policy 头，存在 referrer 信息泄露风险", "low"),
]

SENSITIVE_PATHS = [
    "/.git/config", "/.git/HEAD", "/.env", "/.svn/entries", "/admin", "/manage",
    "/wp-admin", "/phpinfo.php", "/server-status", "/actuator", "/actuator/env",
    "/swagger-ui.html", "/swagger-ui/index.html", "/api-docs", "/robots.txt",
    "/backup.zip", "/config.php", "/.DS_Store",
]

HTTP_HEADER_PRODUCT = re.compile(r"nginx[/\s](\d[\w\.\-]*)", re.I)


class BuiltinHttpScanner(ScannerPlugin):
    name = "builtin_web"
    scan_type = "web"
    description = "内置 Web 应用安全检测引擎（HTTP 指纹 + 响应头 + 敏感路径）"

    def detect(self):
        return True

    def scan(self, target, config):
        import httpx

        url = target.get("url") or target.get("domain") or target.get("target")
        if url and not url.startswith(("http://", "https://")):
            url = f"http://{url}"
        if not url:
            return build_result(self.name, self.scan_type, str(target), error="缺少 URL 目标")

        timeout = float(config.get("timeout", 10))
        findings = []
        headers_map = {}

        try:
            resp = httpx.get(url, timeout=timeout, verify=False, follow_redirects=True)
            headers_map = {k.lower(): v for k, v in resp.headers.items()}
            title = ""
            body = resp.text[:200000] if resp.text else ""
            m = re.search(r"<title[^>]*>([^<]+)</title>", body, re.I)
            if m:
                title = m.group(1).strip()[:100]

            server = headers_map.get("server", "")
            if server:
                pm = HTTP_HEADER_PRODUCT.search(server)
                if pm:
                    version = pm.group(1)
                    findings.append({
                        "title": "Web 中间件版本暴露",
                        "severity": "low", "cvss_score": 2.0, "cve_id": None,
                        "affected_component": server,
                        "evidence": f"响应头 Server: {server}",
                        "solution": "隐藏或加固 Web 中间件版本信息",
                    })

            for header, note, severity in MISSING_HEADER_RULES:
                if header.lower() not in headers_map:
                    findings.append({
                        "title": f"缺少安全响应头 {header}",
                        "severity": severity,
                        "cvss_score": 3.0 if severity == "medium" else 1.0,
                        "cve_id": None,
                        "affected_component": url,
                        "evidence": f"HTTP 响应中未发现 {header} 响应头",
                        "solution": f"在 Web 服务器配置中添加 {header} 响应头",
                    })
        except Exception as e:
            return build_result(self.name, self.scan_type, url, error=f"目标不可达: {e}")

        base = url.rstrip("/")
        for path in SENSITIVE_PATHS:
            try:
                r = httpx.get(f"{base}{path}", timeout=timeout, verify=False,
                              follow_redirects=False)
                if r.status_code == 200 and path != "/robots.txt":
                    findings.append({
                        "title": f"敏感路径可访问 {path}",
                        "severity": "medium", "cvss_score": 5.0, "cve_id": None,
                        "affected_component": f"{base}{path}",
                        "evidence": f"GET {base}{path} 返回 200",
                        "solution": "移除或限制该敏感路径的访问权限",
                    })
            except Exception:
                continue

        services = [{"port": None, "protocol": "http", "service_name": "http",
                     "version": headers_map.get("server", ""),
                     "banner": f"title={title}"}]
        return build_result(self.name, self.scan_type, url,
                            services=services, findings=findings)


registry.register(BuiltinHttpScanner())
