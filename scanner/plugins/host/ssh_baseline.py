"""SSH 服务安全基线检查插件：核验 sshd_config 安全配置。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

SSH_CHECKS = [
    {
        "key": "permit_root_login",
        "name": "SSH 禁止 root 直接登录",
        "cmd": "grep -E '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*PermitRootLogin\s+yes",
        "severity": "high",
        "solution": "设置 PermitRootLogin no，用普通用户登录后 su",
    },
    {
        "key": "password_auth",
        "name": "SSH 禁用密码登录（建议密钥认证）",
        "cmd": "grep -E '^PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*PasswordAuthentication\s+yes",
        "severity": "medium",
        "solution": "设置 PasswordAuthentication no，启用密钥认证",
    },
    {
        "key": "empty_password",
        "name": "SSH 禁止空口令登录",
        "cmd": "grep -E '^PermitEmptyPasswords' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*PermitEmptyPasswords\s+yes",
        "severity": "high",
        "solution": "设置 PermitEmptyPasswords no",
    },
    {
        "key": "protocol",
        "name": "SSH 禁止使用 SCP/旧协议明文传输",
        "cmd": "grep -E '^Protocol' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*Protocol\s+1",
        "severity": "medium",
        "solution": "Protocol 设置为 2，禁用 SSHv1",
    },
    {
        "key": "x11_forwarding",
        "name": "禁用 X11Forwarding",
        "cmd": "grep -E '^X11Forwarding' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*X11Forwarding\s+yes",
        "severity": "low",
        "solution": "设置 X11Forwarding no，减少会话劫持风险",
    },
    {
        "key": "idle_timeout",
        "name": "SSH 空闲会话自动断开",
        "cmd": "grep -E '^ClientAliveInterval' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*ClientAliveInterval\s+0|not-set",
        "severity": "low",
        "solution": "设置 ClientAliveInterval 300、ClientAliveCountMax 3",
    },
    {
        "key": "max_auth_tries",
        "name": "SSH 限制最大认证尝试次数",
        "cmd": "grep -E '^MaxAuthTries' /etc/ssh/sshd_config 2>/dev/null || echo 'not-set'",
        "bad_re": r"(?i)^\s*MaxAuthTries\s+(1[0-9]|[2-9][0-9]|[1-9][0-9]{2,})",
        "severity": "medium",
        "solution": "设置 MaxAuthTries 4~6，防止口令暴力破解",
    },
]


class SSHBashlinePlugin(ScannerPlugin):
    name = "ssh_baseline"
    scan_type = "host"
    description = "SSH 服务安全基线检查（sshd_config 核验）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)
        findings = []
        for check in SSH_CHECKS:
            out = run_cmd(client, check["cmd"])
            if re.search(check["bad_re"], out, re.I | re.M):
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high"
                        else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"ssh:{host}",
                    "evidence": f"检查命令输出: {out[:200]}",
                    "solution": check["solution"],
                })
        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(SSHBashlinePlugin())
