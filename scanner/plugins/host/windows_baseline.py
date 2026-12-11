"""Windows 安全基线检查插件：通过 SSH + PowerShell 采集安全配置。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

WIN_CHECKS = [
    {
        "key": "guest_account",
        "name": "禁用 Guest 账户",
        "cmd": "powershell -Command \"(Get-LocalUser -Name Guest).Enabled\" 2>/dev/null",
        "bad_re": r"(?i)^True$",
        "severity": "high",
        "solution": "禁用 Guest 账户：Disable-LocalUser -Name Guest",
    },
    {
        "key": "blank_password",
        "name": "禁止空密码账户",
        "cmd": "powershell -Command \"(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa').LimitBlankPasswordUse\" 2>/dev/null",
        "bad_re": r"(?i)^0$",
        "severity": "medium",
        "solution": "设置 LimitBlankPasswordUse=1，禁止空密码账户远程登录",
    },
    {
        "key": "firewall",
        "name": "Windows 防火墙全部启用",
        "cmd": "powershell -Command \"Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $False} | Select-Object -First 1 -ExpandProperty Name\" 2>/dev/null",
        "bad_re": r"(?i)^(Domain|Private|Public)$",
        "severity": "medium",
        "solution": "启用全部防火墙配置文件：Set-NetFirewallProfile -Enabled True",
    },
    {
        "key": "auto_update",
        "name": "启用 Windows 自动更新",
        "cmd": "powershell -Command \"(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update').NoAutoUpdate\" 2>/dev/null",
        "bad_re": r"(?i)^1$",
        "severity": "low",
        "solution": "关闭 NoAutoUpdate 设置（设为 0），启用自动更新",
    },
    {
        "key": "winrm",
        "name": "禁用不必要的 WinRM 远程管理",
        "cmd": "powershell -Command \"Get-Service WinRM | Select-Object -ExpandProperty Status\" 2>/dev/null",
        "bad_re": r"(?i)^Running$",
        "severity": "low",
        "solution": "若非必要，禁用 WinRM：Set-Service WinRM -StartupType Disabled",
    },
]


class WindowsBaselinePlugin(ScannerPlugin):
    name = "windows_baseline"
    scan_type = "host"
    description = "Windows 安全基线检查（SSH + PowerShell 采集）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        os_info = (target.get("os_info") or "").lower()
        if os_info and "windows" not in os_info:
            return build_result(self.name, self.scan_type, host,
                                error=f"目标 {host} 系统指纹为 {os_info}，非 Windows 系统")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)
        findings = []
        for check in WIN_CHECKS:
            out = run_cmd(client, check["cmd"])
            if re.search(check["bad_re"], out, re.I | re.M):
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high"
                        else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"windows:{host}",
                    "evidence": f"检查命令输出: {out[:200]}",
                    "solution": check["solution"],
                })
        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(WindowsBaselinePlugin())
