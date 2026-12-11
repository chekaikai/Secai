"""Redis 安全基线检查插件：通过 SSH 采集 Redis 配置并核对安全要求。"""

import re

from ...core.base import ScannerPlugin, build_result
from ...core.registry import registry
from ._ssh import connect_ssh, run_cmd

REDIS_CHECKS = [
    {
        "key": "requirepass",
        "name": "Redis 设置 requirepass 强口令",
        "cmd": "redis-cli CONFIG GET requirepass 2>/dev/null | tail -1 || echo ''",
        "bad_re": r"^$",
        "severity": "high",
        "solution": "在 redis.conf 设置 requirepass 强口令并重启 Redis",
    },
    {
        "key": "protected_mode",
        "name": "开启 protected-mode 保护模式",
        "cmd": "redis-cli CONFIG GET protected-mode 2>/dev/null | tail -1 || echo ''",
        "bad_re": r"(?i)^no$",
        "severity": "high",
        "solution": "设置 protected-mode yes，禁止无认证外部访问",
    },
    {
        "key": "bind",
        "name": "Redis 禁止绑定 0.0.0.0",
        "cmd": "redis-cli CONFIG GET bind 2>/dev/null | tail -1 || echo ''",
        "bad_re": r"(?i)0\.0\.0\.0|\*|^\s*-\s*0\s*$",
        "severity": "medium",
        "solution": "设置 bind 为 127.0.0.1 或内网地址，避免公网暴露",
    },
    {
        "key": "dangerous_commands",
        "name": "禁用/重命名高危命令（FLUSHALL、CONFIG、EVAL 等）",
        "cmd": "redis-cli CONFIG GET rename-command 2>/dev/null | tail -1 || echo ''",
        "bad_re": r"^$",
        "severity": "medium",
        "solution": "在 redis.conf 用 rename-command 重命名高危命令，或使用 ACL 限制",
    },
    {
        "key": "maxmemory_policy",
        "name": "设置 maxmemory-policy 淘汰策略",
        "cmd": "redis-cli CONFIG GET maxmemory-policy 2>/dev/null | tail -1 || echo ''",
        "bad_re": r"(?i)^noeviction$",
        "severity": "low",
        "solution": "按业务设置 maxmemory-policy（如 allkeys-lru），避免内存耗尽",
    },
]


class RedisBaselinePlugin(ScannerPlugin):
    name = "redis_baseline"
    scan_type = "host"
    description = "Redis 安全基线检查（SSH 采集）"

    def detect(self):
        return True

    def scan(self, target, config):
        host = target.get("host") or target.get("ip_address") or target.get("target")
        client, err = connect_ssh(target, config)
        if err:
            return build_result(self.name, self.scan_type, host, error=err)
        findings = []
        for check in REDIS_CHECKS:
            out = run_cmd(client, check["cmd"])
            if re.search(check["bad_re"], out, re.M):
                findings.append({
                    "title": f"{check['name']} 不符合要求",
                    "severity": check["severity"],
                    "cvss_score": 7.5 if check["severity"] == "high"
                        else 5.0 if check["severity"] == "medium" else 2.0,
                    "cve_id": None,
                    "affected_component": f"redis:{host}",
                    "evidence": f"检查命令输出: {out[:200]}",
                    "solution": check["solution"],
                })
        return build_result(self.name, self.scan_type, host, findings=findings)


registry.register(RedisBaselinePlugin())
