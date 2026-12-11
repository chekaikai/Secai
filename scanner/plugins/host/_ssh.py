"""SSH 连接辅助：供主机类插件（OS 漏洞 / 各基线）复用。"""

import subprocess
import time

try:
    import paramiko
except ImportError:
    paramiko = None

# SSH 服务端在负载较高或开启反向 DNS 时可能较晚返回协议头，
# 默认 10 秒容易触发 "Error reading SSH protocol banner"，这里放宽并重试。
BANNER_TIMEOUT = 30
CONNECT_RETRIES = 2


def connect_ssh(target, config, timeout=10):
    """建立 SSH 连接，返回 (client, error)。client 为 None 时 error 为失败原因。

    - 目标为本机（127.0.0.1/localhost）且无凭据时返回 (None, None)，表示走本地执行。
    - 远程目标缺少凭据时返回 (None, "缺少 SSH 凭据…")。
    """
    host = target.get("host") or target.get("ip_address") or target.get("target")
    user = target.get("ssh_user") or config.get("ssh_user")
    password = target.get("ssh_password") or config.get("ssh_password")
    port = int(target.get("ssh_port") or config.get("ssh_port") or 22)
    if not host:
        return None, "缺少目标地址"
    is_local = host in ("127.0.0.1", "localhost", "::1")
    if is_local and not user:
        return None, None  # 本机无凭据，允许本地命令执行
    if not user:
        return None, "缺少 SSH 用户名（资产需登记登录用户）"
    if not password:
        return None, "缺少 SSH 密码（资产需登记登录密码，凭据经加密存储）"
    if paramiko is None:
        return None, "未安装 paramiko，无法建立 SSH 连接"

    last_err = None
    for attempt in range(CONNECT_RETRIES):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                host,
                port=port,
                username=user,
                password=password,
                timeout=timeout,
                banner_timeout=max(BANNER_TIMEOUT, timeout),
                auth_timeout=max(BANNER_TIMEOUT, timeout),
                allow_agent=False,
                look_for_keys=False,
            )
            return client, None
        except paramiko.AuthenticationException as e:
            client.close()
            return None, f"SSH 认证失败：{e}（请检查资产登记的用户名/密码）"
        except Exception as e:  # 网络抖动、协议头读取超时等，重试一次
            last_err = e
            client.close()
            if attempt + 1 < CONNECT_RETRIES:
                time.sleep(2)

    msg = str(last_err)
    if "banner" in msg.lower():
        msg += ("（目标端口可连通但未正常返回 SSH 协议头，请确认 sshd 正常运行，"
                "并检查服务器 MaxStartups 限流、fail2ban 或防火墙是否拦截平台地址）")
    return None, f"SSH 连接失败: {msg}"


def run_cmd(client, cmd, timeout=15):
    """在远程主机（client）或本机执行命令，返回 stdout/stderr 合并文本。"""
    if client is None:
        try:
            out = subprocess.run(cmd, shell=True, capture_output=True,
                                 text=True, timeout=timeout)
            return (out.stdout or out.stderr).strip()
        except Exception:
            return ""
    try:
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        return (stdout.read().decode("utf-8", "ignore")
                + stderr.read().decode("utf-8", "ignore")).strip()
    except Exception:
        return ""
