"""Linux 安全基线检查插件：通过 SSH 或本地执行采集系统安全配置。"""

import shutil
import subprocess

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry

# 基线检查项：命令、正则判定、说明
BASELINE_CHECKS = [
    {
        "key": "ssh_permit_root_login",
        "name": "SSH 禁止 root 直接登录",
        "cmd": "grep -E '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null",
        "bad_re": r"(?i)yes",
        "severity": "high",
        "solution": "修改 /etc/ssh/sshd_config 设置 PermitRootLogin no，并重启 sshd",
    },
    {
        "key": "ssh_password_auth",
        "name": "SSH 禁用密码登录（建议密钥认证）",
        "cmd": "grep -E '^PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null",
        "bad_re": r"(?i)yes",
        "severity": "medium",
        "solution": "设置 PasswordAuthentication no，启用密钥认证",
    },
    {
        "key": "ssh_max_auth_tries",
        "name": "SSH 最大认证尝试次数限制",
        "cmd": "grep -E '^MaxAuthTries' /etc/ssh/sshd_config 2>/dev/null",
        "bad_re": r"(?i)^\s*MaxAuthTries\s*[1-3]\s*$",
        "severity": "low",
        "solution": "设置 MaxAuthTries 4 以内",
    },
    {
        "key": "root_login",
        "name": "系统 root 账号密码策略",
        "cmd": "passwd -S root 2>/dev/null",
        "bad_re": r"(?i)NP",
        "severity": "medium",
        "solution": "为 root 设置强密码",
    },
    {
        "key": "core_dump",
        "name": "禁止核心转储",
        "cmd": "grep -E '^\\*\\s+hard\\s+core' /etc/security/limits.conf 2>/dev/null || echo 'no-rule'",
        "bad_re": r"(?i)no-rule",
        "severity": "low",
        "solution": "在 /etc/security/limits.conf 添加 * hard core 0",
    },
    {
        "key": "password_min_len",
        "name": "口令最小长度不小于 8",
        "cmd": "grep -E '^PASS_MIN_LEN' /etc/login.defs 2>/dev/null",
        "bad_re": r"(?i)^\s*PASS_MIN_LEN\s*([0-7])\s*$",
        "severity": "high",
        "solution": "设置 PASS_MIN_LEN 8 及以上",
    },
]


def _run_local(cmd):
    try:
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
        return (out.stdout or out.stderr).strip()
    except Exception:
        return ""


class LinuxBaselinePlugin(ScannerPlugin):
    name = "linux_baseline"
    scan_type = "host"
    description = "Linux 系统安全基线检查（SSH/本地）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        ssh_user = target.get("ssh_user") or config.get("ssh_user")
        ssh_port = int(target.get("ssh_port") or config.get("ssh_port") or 22)

        use_ssh = ssh_user and host and host not in ("127.0.0.1", "localhost", "::1")

        if use_ssh:
            try:
                import paramiko
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(host, port=ssh_port, username=ssh_user, timeout=10)
            except Exception as e:
                return build_result(self.name, self.scan_type, host,
                                    error=f"SSH 连接失败: {e}")
        elif not (host and (host == "127.0.0.1" or host == "localhost")):
            return build_result(self.name, self.scan_type, host,
                                error="缺少 SSH 凭据且非本机目标，无法执行基线检查")

        findings = []
        for check in BASELINE_CHECKS:
            if use_ssh:
                stdin, stdout, stderr = client.exec_command(check["cmd"], timeout=15)
                output = (stdout.read().decode("utf-8", "ignore") or "").strip()
            else:
                output = _run_local(check["cmd"])
            import re
            bad = bool(re.search(check["bad_re"], output))
            if bad:
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high" else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"linux:{host}",
                    "evidence": f"检查命令输出: {output}",
                    "solution": check["solution"],
                })

        if use_ssh:
            client.close()

        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(LinuxBaselinePlugin())
