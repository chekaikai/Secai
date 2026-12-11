"""操作系统漏洞扫描插件：采集 OS 版本与关键组件版本，匹配已知 CVE。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

# 发行版 EOL / 已知风险规则：按 os-release 中的发行版与版本号匹配
OS_RELEASE_RULES = [
    {
        "regex": re.compile(r"Ubuntu 18\.04", re.I),
        "title": "Ubuntu 18.04 已停止标准维护（EOL）",
        "cve": "CVE-2021-3156",
        "severity": "high", "cvss": 7.8,
        "solution": "升级至受支持的 Ubuntu LTS（20.04/22.04+），未升级前避免暴露不必要服务",
    },
    {
        "regex": re.compile(r"Ubuntu 20\.04", re.I),
        "title": "Ubuntu 20.04 标准支持已到期，存在未修复漏洞风险",
        "cve": None,
        "severity": "medium", "cvss": 5.0,
        "solution": "升级至 Ubuntu 22.04/24.04 LTS，或购买 ESM 延长维护",
    },
    {
        "regex": re.compile(r"CentOS[ _]?Linux release 7\.", re.I),
        "title": "CentOS 7 已停止维护（EOL）",
        "cve": None,
        "severity": "high", "cvss": 7.5,
        "solution": "迁移至 AlmaLinux/Rocky Linux 等受支持的发行版",
    },
    {
        "regex": re.compile(r"Debian GNU/Linux (9|10)\b", re.I),
        "title": "Debian 9/10 已停止维护（EOL）",
        "cve": None,
        "severity": "high", "cvss": 7.5,
        "solution": "升级至 Debian 11/12，并同步更新全部软件包",
    },
    {
        "regex": re.compile(r"Debian GNU/Linux 11\b", re.I),
        "title": "Debian 11 已停止维护（EOL）",
        "cve": None,
        "severity": "medium", "cvss": 5.0,
        "solution": "升级至 Debian 12（bookworm）",
    },
]

# 关键组件 CVE 规则：min_bad 表示低于该版本即命中
COMPONENT_RULES = [
    {
        "name": "openssl",
        "cmd": "openssl version 2>/dev/null || true",
        "regex": re.compile(r"OpenSSL (\d+)\.(\d+)\.(\d+)"),
        "min_bad": (3, 0, 7),
        "cve": "CVE-2022-3602",
        "title": "OpenSSL 存在 X.509 邮件地址缓冲区溢出漏洞",
        "severity": "high", "cvss": 8.8,
        "solution": "升级 OpenSSL 至 3.0.7 及以上，或使用发行版安全补丁",
    },
    {
        "name": "openssh",
        "cmd": "ssh -V 2>&1 || true",
        "regex": re.compile(r"OpenSSH[_\s/](\d+)\.(\d+)(?:p(\d+))?", re.I),
        "min_bad": (9, 8, 0),
        "cve": "CVE-2024-6387",
        "title": "OpenSSH regreSSHion 远程代码执行漏洞",
        "severity": "critical", "cvss": 9.8,
        "solution": "升级 OpenSSH 至 9.8p1 及以上版本",
    },
    {
        "name": "glibc",
        "cmd": "ldd --version 2>&1 | head -1 || true",
        "regex": re.compile(r"(\d+)\.(\d+)"),
        "min_bad": (2, 36),
        "cve": "CVE-2023-4911",
        "title": "glibc 本地提权漏洞（Looney Tunables）",
        "severity": "high", "cvss": 7.8,
        "solution": "升级 glibc 至 2.36 及以上（含发行版安全补丁）",
    },
    {
        "name": "kernel",
        "cmd": "uname -r 2>/dev/null || true",
        "regex": re.compile(r"(\d+)\.(\d+)\.(\d+)"),
        "min_bad": (6, 6, 14),
        "cve": "CVE-2024-1086",
        "title": "Linux 内核 use-after-free 提权漏洞（受影响版本需人工确认）",
        "severity": "medium", "cvss": 5.0,
        "solution": "升级内核至 6.6.14+（或发行版对应修复版本），并核对 CVE-2024-1086 受影响范围",
    },
]


class OSVulnPlugin(ScannerPlugin):
    name = "os_vuln"
    scan_type = "host"
    description = "操作系统漏洞扫描（OS 版本与关键组件 CVE 匹配）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)

        findings = []
        os_release = target.get("os_info") or ""

        # 远程采集 / 本机采集
        if client is not None or host in ("127.0.0.1", "localhost", "::1"):
            release_out = run_cmd(client, "cat /etc/os-release 2>/dev/null; "
                                          "cat /etc/redhat-release 2>/dev/null; true")
            if release_out:
                os_release = release_out

        # 1) 发行版 EOL 规则
        for rule in OS_RELEASE_RULES:
            if rule["regex"].search(os_release or ""):
                findings.append(_make_finding(rule, "系统发行版", os_release[:200]))
                break

        # 2) 关键组件版本规则
        for rule in COMPONENT_RULES:
            if rule["name"] == "kernel" and host in ("127.0.0.1", "localhost", "::1"):
                # 本机直接读内核版本
                out = run_cmd(None, "uname -r 2>/dev/null || true")
            else:
                out = run_cmd(client, rule["cmd"]) if client is not None else \
                    run_cmd(None, rule["cmd"]) if host in ("127.0.0.1", "localhost", "::1") else None
            if not out:
                continue
            m = rule["regex"].search(out)
            if not m:
                continue
            ver = tuple(int(g or 0) for g in m.groups())
            if _cmp_ver(ver, rule["min_bad"]) < 0:
                findings.append(_make_finding(rule, rule["name"], out[:200]))

        # 3) 远程且无凭据时，仅凭资产指纹给出提示
        if client is None and host not in ("127.0.0.1", "localhost", "::1"):
            findings.append({
                "title": "操作系统版本未采集，建议登记 SSH 凭据后复查",
                "severity": "low", "cvss_score": 1.0, "cve_id": None,
                "affected_component": f"os:{host}",
                "evidence": f"目标 {host} 未提供 SSH 凭据，无法采集系统版本信息",
                "solution": "在资产管理中登记该资产的 SSH 登录凭据，重新执行本扫描",
            })

        return build_result(self.name, self.scan_type, host,
                            findings=findings, os_info=os_release or None)


def _make_finding(rule, component, evidence):
    return {
        "title": rule["title"],
        "severity": rule["severity"],
        "cvss_score": rule["cvss"],
        "cve_id": rule.get("cve"),
        "affected_component": component,
        "evidence": evidence[:500],
        "solution": rule["solution"],
    }


def _cmp_ver(a, b):
    return (a > b) - (a < b)


registry.register(OSVulnPlugin())
