"""Kubernetes 安全检查插件：优先调用 kube-bench，未安装时降级为内置静态检查。"""

import json
import shutil
import subprocess
import tempfile

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

# 内置静态检查：kubelet/kube-apiserver 常见不安全配置
K8S_STATIC_CHECKS = [
    {
        "key": "anonymous_auth",
        "name": "kube-apiserver 禁止匿名访问",
        "cmd": "grep -rE '--anonymous-auth' /etc/kubernetes/manifests 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)--anonymous-auth[= ]+true|not-set",
        "severity": "high",
        "solution": "kube-apiserver 增加 --anonymous-auth=false",
    },
    {
        "key": "kubelet_read_only",
        "name": "kubelet 禁止只读端口（10255）",
        "cmd": "grep -rE '--read-only-port' /etc/kubernetes/kubelet.conf /var/lib/kubelet/config.yaml 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)--read-only-port[= ]+10255|not-set",
        "severity": "medium",
        "solution": "设置 --read-only-port=0，关闭 kubelet 只读端口",
    },
    {
        "key": "kubelet_tls",
        "name": "kubelet 启用 TLS 认证",
        "cmd": "grep -rE '--anonymous-auth|--tls-cert-file' /var/lib/kubelet/config.yaml 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)not-set",
        "severity": "medium",
        "solution": "kubelet 配置 TLS 证书与客户端认证",
    },
    {
        "key": "etcd_noauth",
        "name": "etcd 开启客户端认证",
        "cmd": "grep -rE '--client-cert-auth' /etc/kubernetes/manifests/etcd.yaml 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)not-set",
        "severity": "high",
        "solution": "etcd 配置 --client-cert-auth=true 与证书",
    },
]


class KubernetesCheckPlugin(ScannerPlugin):
    name = "k8s_check"
    scan_type = "host"
    description = "Kubernetes 安全基线检查（kube-bench / 静态检查）"

    def detect(self):
        return True  # 内置静态检查始终可用

    def _run_kube_bench(self, host, client):
        """本机/SSH 执行 kube-bench，返回 normalized findings 或 None。"""
        kube_bench = shutil.which("kube-bench")
        if not kube_bench:
            return None
        if client is not None:
            # 远程：通过 SSH 执行并读取 JSON
            out = run_cmd(client, "kube-bench --json 2>/dev/null || true")
        else:
            try:
                p = subprocess.run(["kube-bench", "--json"], capture_output=True,
                                   text=True, timeout=120)
                out = p.stdout or p.stderr
            except Exception:
                return None
        if not out:
            return None
        try:
            data = json.loads(out[out.index("{"):] if "{" in out else out)
        except (ValueError, IndexError):
            return None
        findings = []
        for section in data.get("sections", []):
            for check in section.get("checks", []):
                status = check.get("status", "")
                if status in ("FAIL", "WARN"):
                    findings.append({
                        "title": f"[kube-bench {section.get('id','')}] {check.get('text','')[:200]}",
                        "severity": "high" if status == "FAIL" else "medium",
                        "cvss_score": 7.5 if status == "FAIL" else 5.0,
                        "cve_id": None,
                        "affected_component": f"kubernetes:{host}",
                        "evidence": check.get("audit", ""),
                        "solution": f"{check.get('remediation','')}（kube-bench {check.get('id','')}）",
                    })
        return findings or None

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)

        findings = []
        # 1) kube-bench 优先
        kb = self._run_kube_bench(host, client)
        if kb:
            findings.extend(kb)
        # 2) 内置静态检查兜底
        for check in K8S_STATIC_CHECKS:
            if client is not None:
                out = run_cmd(client, check["cmd"])
            else:
                out = run_cmd(None, check["cmd"])
            import re
            if re.search(check["bad_re"], out, re.I | re.M):
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high"
                        else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"kubernetes:{host}",
                    "evidence": f"检查命令输出: {out[:200]}",
                    "solution": check["solution"],
                })
        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(KubernetesCheckPlugin())
