"""SSL/TLS 安全检测插件：TLS 版本、证书有效期、弱密码套件检查。"""

import socket
import ssl
from datetime import datetime

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry

TLS_PORTS = [443, 8443, 9443, 10443]

# 推荐的 TLS 版本（过低视为风险）
WEAK_TLS_VERSIONS = {
    ssl.TLSVersion.TLSv1: "TLS 1.0",
    ssl.TLSVersion.TLSv1_1: "TLS 1.1",
}

# 不安全的密码套件关键字（RFC 7540 / 常见弱套件）
WEAK_CIPHER_MARKERS = [
    "CBC", "RC4", "DES", "3DES", "EXPORT", "NULL", "anon", "MD5",
    "SEED", "IDEA", "ARIA", "PSK", "SRP",
]


def _probe(host, port, min_version=ssl.TLSVersion.TLSv1_2):
    """建立 TLS 连接并返回 (tls_version, cipher, cert, error)。"""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = min_version
        with socket.create_connection((host, port), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                ver = tls.version()
                cipher = tls.cipher()
                cert = tls.getpeercert(binary_form=False) or {}
                return ver, cipher, cert, None
    except ssl.SSLError as e:
        return None, None, None, f"TLS 握手失败: {e}"
    except (socket.timeout, OSError, ConnectionError) as e:
        return None, None, None, f"连接失败: {e}"


class SSLTLSPlugin(ScannerPlugin):
    name = "ssl_tls"
    scan_type = "network"
    description = "SSL/TLS 安全检测（TLS 版本 / 证书 / 弱套件）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        if not host:
            return build_result(self.name, self.scan_type, str(target), error="缺少目标地址")

        findings = []
        services = []

        for port in TLS_PORTS:
            ver, cipher, cert, err = _probe(host, port)
            if err:
                continue
            services.append({
                "port": port, "protocol": "tcp",
                "service_name": "https" if port in (443, 8443) else "https-alt",
                "version": ver or "", "banner": "",
            })

            # 1) TLS 版本检查
            tls_version = None
            for v, label in WEAK_TLS_VERSIONS.items():
                if ver and ver == label:
                    tls_version = label
                    break
            if not tls_version and ver:
                # 探测更旧版本是否可用
                for v, label in WEAK_TLS_VERSIONS.items():
                    v2, _, _, _ = _probe(host, port, min_version=v)
                    if v2 and v2 == label:
                        tls_version = label
                        break
            if tls_version:
                findings.append({
                    "title": f"端口 {port} 支持不安全的 TLS 版本 ({tls_version})",
                    "severity": "high", "cvss_score": 7.0, "cve_id": None,
                    "affected_component": f"tls:{host}:{port}",
                    "evidence": f"服务端接受 {tls_version} 握手（当前协商 {ver}）",
                    "solution": "禁用 TLS 1.0/1.1，仅启用 TLS 1.2+，并配置合理密码套件",
                })
            elif not ver:
                pass

            # 2) 弱密码套件检查
            if cipher:
                cipher_name = cipher[0] or ""
                if any(m.lower() in cipher_name.lower() for m in WEAK_CIPHER_MARKERS):
                    findings.append({
                        "title": f"端口 {port} 协商了弱密码套件 {cipher_name}",
                        "severity": "medium", "cvss_score": 5.0, "cve_id": None,
                        "affected_component": f"tls:{host}:{port}",
                        "evidence": f"协商套件: {cipher_name}",
                        "solution": "在服务端禁用 CBC/RC4/弱哈希套件，优先使用 AEAD 套件（TLS_AES_128_GCM 等）",
                    })

            # 3) 证书有效期检查
            if cert and isinstance(cert, dict):
                not_after = cert.get("notAfter") or ""
                not_before = cert.get("notBefore") or ""
                issuer = (cert.get("issuer") or [])
                cn = ""
                for tup in issuer:
                    for k, v in tup:
                        if k == "CN":
                            cn = v
                try:
                    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y GMT")
                except (ValueError, TypeError):
                    expires = None
                if expires:
                    now = datetime.utcnow()
                    if now > expires:
                        findings.append({
                            "title": f"端口 {port} TLS 证书已过期",
                            "severity": "high", "cvss_score": 7.0, "cve_id": None,
                            "affected_component": f"tls:{host}:{port}",
                            "evidence": f"证书有效期至 {not_after}，颁发者 {cn or '未知'}",
                            "solution": "立即更换有效证书",
                        })
                    elif (expires - now).days <= 30:
                        findings.append({
                            "title": f"端口 {port} TLS 证书即将过期",
                            "severity": "low", "cvss_score": 2.0, "cve_id": None,
                            "affected_component": f"tls:{host}:{port}",
                            "evidence": f"证书将在 {expires.strftime('%Y-%m-%d')} 过期，颁发者 {cn or '未知'}",
                            "solution": "提前续期证书，避免服务中断",
                        })

        if not services:
            return build_result(self.name, self.scan_type, host,
                                findings=findings, error=None)

        return build_result(self.name, self.scan_type, host,
                            services=services, findings=findings)


registry.register(SSLTLSPlugin())
