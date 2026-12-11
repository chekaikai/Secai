"""MySQL 安全基线检查插件：通过 SSH 采集 MySQL 配置并核对安全要求。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

# 检查项：远程命令、坏值正则、说明
MYSQL_CHECKS = [
    {
        "key": "root_password",
        "name": "MySQL root 账户设置强口令",
        "cmd": "mysql -N -B -e \"SELECT user,authentication_string FROM mysql.user WHERE user='root' AND (authentication_string='' OR authentication_string IS NULL) LIMIT 1\" 2>/dev/null || echo 'no-root-empty'",
        "bad_re": r"(?i)root",
        "severity": "high",
        "solution": "为 MySQL root 账户设置强口令，禁止空密码登录",
    },
    {
        "key": "bind_address",
        "name": "MySQL 禁止监听 0.0.0.0 开放访问",
        "cmd": "mysql -N -B -e \"SELECT @@bind_address\" 2>/dev/null || grep -E '^\\s*bind-address' /etc/mysql/my.cnf 2>/dev/null || echo ''",
        "bad_re": r"(?i)0\.0\.0\.0",
        "severity": "medium",
        "solution": "设置 bind-address 为内网地址或 127.0.0.1，禁止全 0.0.0.0 监听",
    },
    {
        "key": "validate_password",
        "name": "启用 validate_password 密码强度插件",
        "cmd": "mysql -N -B -e \"SELECT plugin_name FROM information_schema.plugins WHERE plugin_name='validate_password'\" 2>/dev/null || echo ''",
        "bad_re": r"^$",
        "severity": "medium",
        "solution": "安装并启用 validate_password 组件，强制密码复杂度与长度",
    },
    {
        "key": "remote_root",
        "name": "禁止 root 远程登录（Host='%'）",
        "cmd": "mysql -N -B -e \"SELECT user,host FROM mysql.user WHERE user='root' AND host='%' LIMIT 1\" 2>/dev/null || echo 'no-remote-root'",
        "bad_re": r"(?i)root",
        "severity": "high",
        "solution": "删除 Host='%' 的 root 账号，仅保留 127.0.0.1/localhost",
    },
    {
        "key": "log_bin",
        "name": "开启二进制日志与审计",
        "cmd": "mysql -N -B -e \"SELECT @@log_bin\" 2>/dev/null || echo ''",
        "bad_re": r"(?i)^0$",
        "severity": "low",
        "solution": "开启 log_bin 二进制日志，必要时启用审计插件",
    },
]


class MySQLBaselinePlugin(ScannerPlugin):
    name = "mysql_baseline"
    scan_type = "host"
    description = "MySQL 安全基线检查（SSH 采集）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)
        findings = []
        for check in MYSQL_CHECKS:
            out = run_cmd(client, check["cmd"])
            if re.search(check["bad_re"], out, re.M):
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high"
                        else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"mysql:{host}",
                    "evidence": f"检查命令输出: {out[:200]}",
                    "solution": check["solution"],
                })
        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(MySQLBaselinePlugin())
