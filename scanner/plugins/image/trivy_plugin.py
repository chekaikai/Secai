"""Trivy 容器镜像漏洞扫描引擎 CLI 封装。"""

import json
import shutil
import subprocess

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry

SEVERITY_MAP = {
    "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
    "LOW": "low", "UNKNOWN": "info", "NEGLIGIBLE": "info",
}
CVSS_MAP = {"critical": 9.8, "high": 8.1, "medium": 5.3, "low": 2.7, "info": 0.0}


class TrivyPlugin(ScannerPlugin):
    name = "trivy"
    scan_type = "image"
    description = "Trivy 容器镜像漏洞扫描引擎"

    def detect(self):
        return bool(shutil.which("trivy"))

    def scan(self, target, config):
        image = target.get("image") or target.get("target")
        if not image:
            return build_result(self.name, self.scan_type, str(target), error="缺少镜像名")

        cmd = ["trivy", "image", "--format", "json", "--quiet", image]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except Exception as e:
            return build_result(self.name, self.scan_type, image, error=f"trivy 执行失败: {e}")

        findings = []
        try:
            data = json.loads(out.stdout)
        except Exception as e:
            return build_result(self.name, self.scan_type, image, error=f"trivy 输出解析失败: {e}")

        for result in data.get("Results", []):
            for v in result.get("Vulnerabilities", []):
                severity = SEVERITY_MAP.get(v.get("Severity", "UNKNOWN"), "info")
                findings.append({
                    "title": v.get("Title", v.get("VulnerabilityID", "未知漏洞")),
                    "severity": severity,
                    "cvss_score": CVSS_MAP.get(severity, 0),
                    "cve_id": v.get("VulnerabilityID"),
                    "affected_component": f"{v.get('PkgName', '')} {v.get('InstalledVersion', '')}".strip(),
                    "evidence": v.get("Description", ""),
                    "solution": v.get("FixedVersion", "升级受影响组件"),
                })

        return build_result(self.name, self.scan_type, image,
                            findings=findings, raw=out.stdout)


registry.register(TrivyPlugin())
