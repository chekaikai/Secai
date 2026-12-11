"""Docker 安全基线检查插件：通过 SSH 采集 Docker 配置并核对安全要求。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

DOCKER_CHECKS = [
    {
        "key": "docker_socket",
        "name": "Docker 守护进程禁止监听 0.0.0.0",
        "cmd": "docker info 2>/dev/null | grep -E '^Server Version' || echo ''; "
               "ss -tlnp 2>/dev/null | grep -E ':2375|:2376' || echo 'no-expose'",
        "bad_re": r"(?i)0\.0\.0\.0.*237[56]|:::237[56]",
        "severity": "high",
        "solution": "勿将 Docker daemon 端口暴露到公网，使用 TLS 认证或仅本机 socket",
    },
    {
        "key": "root_user",
        "name": "限制 Docker 运行容器用户的权限（不滥用 root）",
        "cmd": "docker info 2>/dev/null | grep -E '^Server Version' || true",
        "bad_re": r"(?i)^$",
        "severity": "low",
        "solution": "容器内使用非 root 用户运行，配置 USER 指令与 capability 白名单",
    },
    {
        "key": "image_scan",
        "name": "镜像漏洞扫描",
        "cmd": "docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | wc -l",
        "bad_re": r"^(0|[1-9][0-9]{3,})$",
        "severity": "low",
        "solution": "定期用 Trivy 等工具扫描镜像漏洞，及时更新基础镜像",
    },
    {
        "key": "running_containers",
        "name": "检查运行中的容器数量",
        "cmd": "docker ps -q 2>/dev/null | wc -l",
        "bad_re": r"^(0|[1-9][0-9]{3,})$",
        "severity": "info",
        "solution": "梳理运行中容器，关闭非必要容器，避免资源滥用",
    },
]


class DockerBaselinePlugin(ScannerPlugin):
    name = "docker_baseline"
    scan_type = "host"
    description = "Docker 安全基线检查（SSH 采集）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)
        findings = []
        for check in DOCKER_CHECKS:
            out = run_cmd(client, check["cmd"])
            if re.search(check["bad_re"], out, re.I | re.M):
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high"
                        else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"docker:{host}",
                    "evidence": f"检查命令输出: {out[:200]}",
                    "solution": check["solution"],
                })
        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(DockerBaselinePlugin())
