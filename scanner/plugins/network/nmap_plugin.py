"""Nmap 真实引擎 CLI 封装。"""

import shutil
import subprocess
import xml.etree.ElementTree as ET

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry


class NmapPlugin(ScannerPlugin):
    name = "nmap"
    scan_type = "network"
    description = "Nmap 端口与服务识别引擎"

    def detect(self):
        return bool(shutil.which("nmap"))

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        if not host:
            return build_result(self.name, self.scan_type, str(target), error="缺少目标地址")
        ports = config.get("ports") or "top-100"
        if isinstance(ports, (list, tuple)):
            ports = ",".join(str(p) for p in ports)
        elif ports == "top-100":
            ports = "--top-ports 100"

        cmd = ["nmap", "-sV", "-Pn"]
        cmd += ports.split()
        cmd += [host, "-oX", "-"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except Exception as e:
            return build_result(self.name, self.scan_type, host, error=f"nmap 执行失败: {e}")

        services, findings = [], []
        try:
            root = ET.fromstring(out.stdout)
            for port_elem in root.iter("port"):
                port = int(port_elem.get("portid", 0))
                protocol = port_elem.get("protocol", "tcp")
                svc_name, version = None, None
                for svc in port_elem.iter("service"):
                    svc_name = svc.get("name")
                    version = svc.get("product") or svc.get("version") or ""
                    if svc.get("product"):
                        version = f"{svc.get('product')}/{svc.get('version','')}".strip("/")
                services.append({
                    "port": port, "protocol": protocol,
                    "service_name": svc_name or "unknown",
                    "version": version or "", "banner": "",
                })
        except ET.ParseError as e:
            return build_result(self.name, self.scan_type, host, error=f"nmap 输出解析失败: {e}")

        return build_result(self.name, self.scan_type, host,
                            services=services, findings=findings, raw=out.stdout)


registry.register(NmapPlugin())
