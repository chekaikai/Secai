"""Nuclei 真实引擎 CLI 封装（模板化漏洞检测）。"""

import json
import shutil
import subprocess

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry

SEVERITY_MAP = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info", "unknown": "info",
}
CVSS_MAP = {"critical": 9.8, "high": 8.1, "medium": 5.3, "low": 2.7, "info": 0.0}


class NucleiPlugin(ScannerPlugin):
    name = "nuclei"
    scan_type = "web"
    description = "Nuclei 模板化漏洞检测引擎"

    def detect(self):
        return bool(shutil.which("nuclei"))

    def scan(self, target, config):
        url = target.get("url") or target.get("domain") or target.get("target")
        if url and not url.startswith(("http://", "https://")):
            url = f"http://{url}"
        if not url:
            return build_result(self.name, self.scan_type, str(target), error="缺少 URL 目标")

        cmd = ["nuclei", "-u", url, "-json", "-silent", "-timeout", str(config.get("timeout", 10))]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except Exception as e:
            return build_result(self.name, self.scan_type, url, error=f"nuclei 执行失败: {e}")

        findings = []
        raw_lines = []
        for line in out.stdout.splitlines():
            try:
                item = json.loads(line)
                raw_lines.append(line)
            except Exception:
                continue
            severity = SEVERITY_MAP.get(item.get("info", {}).get("severity", "info"), "info")
            findings.append({
                "title": item.get("info", {}).get("name", "Nuclei 检测项"),
                "severity": severity,
                "cvss_score": CVSS_MAP.get(severity, 0),
                "cve_id": item.get("info", {}).get("classification", {}).get("cve-id"),
                "affected_component": item.get("matched-at") or url,
                "evidence": item.get("info", {}).get("description", ""),
                "solution": item.get("info", {}).get("remediation", ""),
            })

        return build_result(self.name, self.scan_type, url,
                            findings=findings, raw="\n".join(raw_lines))


registry.register(NucleiPlugin())
