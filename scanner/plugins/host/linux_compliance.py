"""Linux 主机等保检查项自动检测规则。

每个检查项（control_code）拆分为若干可验证的子要求，逐条执行命令并判定：
符合 / 不符合 / 无法判定（命令不可用、无输出或输出不足以判断）。
检查结果同时给出符合项、不符合项、无法判定项的说明，供前端展示明细。
"""

import re
import platform
import time

from ._ssh import connect_ssh, run_cmd

PASS = "符合"
FAIL = "不符合"
UNKNOWN = "无法判定"

_UNSAFE_ALGO_RE = r"3des|arcfour|hmac-md5|diffie-hellman-group1"


# ---------------------------------------------------------------------------
# 判定器
# ---------------------------------------------------------------------------

def _text(out):
    return (out or "").strip()


def _has(pattern):
    def judge(out):
        if not _text(out):
            return None
        return bool(re.search(pattern, out, re.I | re.M))
    return judge


def _not_has(pattern):
    def judge(out):
        if not _text(out):
            return None
        return not re.search(pattern, out, re.I | re.M)
    return judge


def _num(pattern):
    def judge(out):
        m = re.search(pattern, out, re.I | re.M)
        if not m:
            return None
        try:
            return int(m.group(1))
        except (TypeError, ValueError):
            return None
    return judge


def _min(pattern, threshold):
    get = _num(pattern)

    def judge(out):
        v = get(out)
        return None if v is None else v >= threshold
    return judge


def _max(pattern, threshold):
    get = _num(pattern)

    def judge(out):
        v = get(out)
        return None if v is None else v <= threshold
    return judge


def _between(pattern, low, high):
    get = _num(pattern)

    def judge(out):
        v = get(out)
        return None if v is None else low <= v <= high
    return judge


def _only_root(out):
    names = [x for x in _text(out).split() if x]
    if not names:
        return None
    return names == ["root"]


def _list_has(marker):
    """命令以 marker 结尾：marker 之前有内容视为命中。"""
    def judge(out):
        if marker not in (out or ""):
            return None
        return bool(out.split(marker)[0].strip())
    return judge


def _list_empty(marker):
    """命令以 marker 结尾：marker 之前没有内容视为符合。"""
    def judge(out):
        if marker not in (out or ""):
            return None
        return not out.split(marker)[0].strip()
    return judge


def _scan_empty_rc(out):
    """命令以 RC=$? 结尾：返回码大于 1（命令失败）时视为无法判定。"""
    m = re.search(r"RC=(\d+)", out or "")
    if not m:
        return None
    if int(m.group(1)) > 1:
        return None
    return not re.split(r"RC=\d+", out)[0].strip()


def _recent_ts(days, marker):
    def judge(out):
        if marker not in (out or ""):
            return None
        now = time.time()
        for token in out.split(marker)[0].split():
            try:
                ts = int(token)
            except ValueError:
                continue
            if now - ts <= days * 86400:
                return True
        return False
    return judge


def _modes(max_mode):
    def judge(out):
        modes = re.findall(r"(?m)^\s*([0-7]{3,4})\b", out or "")
        if not modes:
            return None
        return all(int(m, 8) <= max_mode for m in modes)
    return judge


def _pw_classes(out):
    if not _text(out):
        return None
    m = re.search(r"^\s*minclass\s*=\s*(\d+)", out, re.I | re.M)
    if m and int(m.group(1)) >= 3:
        return True
    credits = 0
    for key in ("dcredit", "ucredit", "lcredit", "ocredit"):
        mm = re.search(rf"^\s*{key}\s*=\s*(-?\d+)", out, re.I | re.M)
        if mm and int(mm.group(1)) < 0:
            credits += abs(int(mm.group(1)))
    if credits == 0:
        return False
    return credits >= 3


def _ssh_algorithms(out):
    if not _text(out):
        return None
    return not re.search(_UNSAFE_ALGO_RE, out, re.I)


def _services_absent(extra_pattern):
    def judge(out):
        if not _text(out):
            return None
        return not re.search(r"(?m)^(enabled|active)\b|" + extra_pattern, out, re.I)
    return judge


def _log_retention(out):
    if not _text(out):
        return None
    low = out.lower()
    maxage = re.search(r"maxage\s+(\d+)", low)
    if maxage and int(maxage.group(1)) >= 180:
        return True
    rotate = re.search(r"rotate\s+(\d+)", low)
    if not rotate:
        return None
    n = int(rotate.group(1))
    if re.search(r"(?m)^\s*daily\b", low):
        return n >= 180
    if re.search(r"(?m)^\s*weekly\b", low):
        return n >= 26
    if re.search(r"(?m)^\s*monthly\b", low):
        return n >= 6
    return n >= 26


def _audit_retention(out):
    if not _text(out):
        return None
    nums = re.findall(r"(?m)^\s*num_logs\s*=\s*(\d+)", out, re.I)
    if nums and int(nums[0]) >= 6:
        return True
    return bool(re.search(r"max_log_file_action\s*=\s*keep_logs", out, re.I))


def _pending_patches(out):
    m = re.search(r"PENDING=(\d+)", out or "")
    if not m:
        return None
    return int(m.group(1)) == 0


def _le_count(limit):
    def judge(out):
        m = re.search(r"(\d+)", out or "")
        if not m:
            return None
        return int(m.group(1)) <= limit
    return judge


def _swap_encrypted(marker):
    def judge(out):
        if marker not in (out or ""):
            return None
        body = out.split(marker)[0].lower()
        if not body.strip():
            return None
        if "crypt" in body or "luks" in body:
            return True
        if "swap" not in body:
            return True  # 未启用交换分区，剩余信息泄露风险较低
        return False
    return judge


def _all_at_least(min_value):
    def judge(out):
        nums = re.findall(r"\d+", out or "")
        if not nums:
            return None
        return all(int(n) >= min_value for n in nums)
    return judge


def _sysctl_equals(expected):
    def judge(out):
        v = _text(out)
        if not v:
            return None
        return v.split()[0] == str(expected)
    return judge


def _core_dump_ok(out):
    if not _text(out):
        return None
    if "unlimited" in out.lower():
        return False
    nums = re.findall(r"\d+", out)
    if not nums:
        return None
    return all(int(n) == 0 for n in nums)


# ---------------------------------------------------------------------------
# 检查项规则：key 为去掉标点的 control_code（如 L.1.1.1 -> L111）
# ---------------------------------------------------------------------------

RULES = {
    "L111": [
        {"name": "口令最小长度不小于 8 位（login.defs）",
         "cmd": "grep -E '^[[:space:]]*PASS_MIN_LEN' /etc/login.defs 2>/dev/null",
         "judge": _min(r"PASS_MIN_LEN\s+(\d+)", 8),
         "suggestion": "在 /etc/login.defs 设置 PASS_MIN_LEN 8"},
        {"name": "口令最小长度不小于 8 位（pwquality）",
         "cmd": "grep -E '^[[:space:]]*minlen' /etc/security/pwquality.conf 2>/dev/null",
         "judge": _min(r"minlen\s*=\s*(\d+)", 8),
         "suggestion": "在 /etc/security/pwquality.conf 设置 minlen = 8"},
        {"name": "口令包含大写、小写、数字、特殊字符中至少三类",
         "cmd": "grep -E '^[[:space:]]*(minclass|[duol]credit)' /etc/security/pwquality.conf 2>/dev/null",
         "judge": _pw_classes,
         "suggestion": "设置 minclass = 3，或通过 ucredit/lcredit/dcredit/ocredit 要求至少三类字符"},
        {"name": "已启用 pam_pwquality 口令质量模块",
         "cmd": "grep -rhE 'pam_(pwquality|cracklib)' /etc/pam.d/ 2>/dev/null | head -3",
         "judge": _has(r"pam_(pwquality|cracklib)"),
         "suggestion": "在 /etc/pam.d/system-auth 或 common-password 中启用 pam_pwquality"},
    ],
    "L112": [
        {"name": "口令有效期限不超过 90 天",
         "cmd": "grep -E '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs 2>/dev/null",
         "judge": _between(r"PASS_MAX_DAYS\s+(\d+)", 1, 90),
         "suggestion": "设置 PASS_MAX_DAYS 90（或更小）"},
        {"name": "口令最短使用期限不少于 1 天",
         "cmd": "grep -E '^[[:space:]]*PASS_MIN_DAYS' /etc/login.defs 2>/dev/null",
         "judge": _min(r"PASS_MIN_DAYS\s+(\d+)", 1),
         "suggestion": "设置 PASS_MIN_DAYS 1（或更大）"},
        {"name": "禁止重复使用最近 5 次及以上的历史口令",
         "cmd": "grep -rhE 'pam_pwhistory|remember[[:space:]]*=' /etc/pam.d/ /etc/security/pwhistory.conf 2>/dev/null | head -5",
         "judge": _min(r"remember\s*=\s*(\d+)", 5),
         "suggestion": "启用 pam_pwhistory 并设置 remember = 5"},
        {"name": "口令到期前提醒不少于 7 天",
         "cmd": "grep -E '^[[:space:]]*PASS_WARN_AGE' /etc/login.defs 2>/dev/null",
         "judge": _min(r"PASS_WARN_AGE\s+(\d+)", 7),
         "suggestion": "设置 PASS_WARN_AGE 7（或更大）"},
    ],
    "L113": [
        {"name": "启用登录失败锁定模块（pam_faillock / pam_tally2）",
         "cmd": "grep -rhE 'pam_(faillock|tally2?)' /etc/pam.d/ 2>/dev/null | head -3",
         "judge": _has(r"pam_(faillock|tally2?)"),
         "suggestion": "在 /etc/pam.d/system-auth 中启用 pam_faillock"},
        {"name": "连续登录失败 5 次以内锁定账户",
         "cmd": "grep -rhE 'deny[[:space:]]*=' /etc/security/faillock.conf /etc/pam.d/ 2>/dev/null | head -5",
         "judge": _max(r"deny\s*=\s*(\d+)", 5),
         "suggestion": "设置 deny = 5（或更小）"},
        {"name": "账户锁定时长不少于 300 秒",
         "cmd": "grep -rhE 'unlock_time[[:space:]]*=' /etc/security/faillock.conf /etc/pam.d/ 2>/dev/null | head -5",
         "judge": _min(r"unlock_time\s*=\s*(\d+)", 300),
         "suggestion": "设置 unlock_time = 300（或更大）"},
    ],
    "L114": [
        {"name": "SSH 服务处于运行状态",
         "cmd": "systemctl is-active sshd ssh 2>/dev/null | grep -x active || echo INACTIVE",
         "judge": _has(r"^active$"),
         "suggestion": "启动并设置 sshd 开机自启"},
        {"name": "未启用 telnet 明文服务",
         "cmd": "systemctl is-enabled telnet.socket 2>/dev/null; systemctl is-active telnet.socket 2>/dev/null; ss -lnt 2>/dev/null | grep -E ':(23)[[:space:]]' || echo NO_TELNET_PORT",
         "judge": _services_absent(r":23\s"),
         "suggestion": "禁用 telnet.socket，使用 SSH 替代"},
        {"name": "未启用 rlogin / rsh 等明文服务",
         "cmd": "systemctl is-enabled rlogin.socket rsh.socket rexec.socket 2>/dev/null; systemctl is-active rlogin.socket rsh.socket rexec.socket 2>/dev/null; ss -lnt 2>/dev/null | grep -E ':(512|513|514)[[:space:]]' || echo NO_R_SERVICES",
         "judge": _services_absent(r":(512|513|514)\s"),
         "suggestion": "禁用 rlogin/rsh/rexec 等明文远程服务"},
        {"name": "SSH 未使用 3DES/RC4/MD5 等弱算法",
         "cmd": "sshd -T 2>/dev/null | grep -Ei '^(ciphers|macs|kexalgorithms)'",
         "judge": _ssh_algorithms,
         "suggestion": "在 sshd_config 中禁用 3des、arcfour、hmac-md5、diffie-hellman-group1"},
    ],
    "L115": [
        {"name": "PermitRootLogin 未设置为 yes",
         "cmd": "grep -RhiE '^[[:space:]]*PermitRootLogin[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null | tail -1",
         "judge": _has(r"PermitRootLogin\s+(no|prohibit-password|forced-commands-only)"),
         "suggestion": "设置 PermitRootLogin no（或 prohibit-password）"},
        {"name": "存在可提权的普通管理账户",
         "cmd": "getent group wheel sudo 2>/dev/null | cut -d: -f4; echo GROUP_DONE",
         "judge": _list_has("GROUP_DONE"),
         "suggestion": "为管理员建立普通账户并加入 wheel/sudo 组，通过 sudo 提权"},
    ],
    "L121": [
        {"name": "仅 root 用户拥有 UID 0",
         "cmd": "awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null",
         "judge": _only_root,
         "suggestion": "删除或修改除 root 外 UID 为 0 的账户"},
        {"name": "不存在空口令账户",
         "cmd": "awk -F: '($2==\"\"){print $1}' /etc/shadow 2>/dev/null; echo \"RC=$?\"",
         "judge": _scan_empty_rc,
         "suggestion": "为空口令账户设置强口令或锁定账户"},
    ],
    "L122": [
        {"name": "/etc/passwd 权限不高于 644",
         "cmd": "stat -c '%a %n' /etc/passwd 2>/dev/null",
         "judge": _modes(0o644),
         "suggestion": "执行 chmod 644 /etc/passwd"},
        {"name": "/etc/shadow 权限不高于 640",
         "cmd": "stat -c '%a %n' /etc/shadow 2>/dev/null",
         "judge": _modes(0o640),
         "suggestion": "执行 chmod 640 /etc/shadow"},
        {"name": "/etc/group 权限不高于 644",
         "cmd": "stat -c '%a %n' /etc/group 2>/dev/null",
         "judge": _modes(0o644),
         "suggestion": "执行 chmod 644 /etc/group"},
        {"name": "/etc/gshadow 权限不高于 640",
         "cmd": "stat -c '%a %n' /etc/gshadow 2>/dev/null",
         "judge": _modes(0o640),
         "suggestion": "执行 chmod 640 /etc/gshadow"},
    ],
    "L123": [
        {"name": "已安装并启用 sudo",
         "cmd": "command -v sudo 2>/dev/null && echo SUDO_OK || echo NO_SUDO",
         "judge": _has(r"SUDO_OK"),
         "suggestion": "安装 sudo 并通过 sudo 精细授权"},
        {"name": "sudoers 未配置 NOPASSWD 免密提权",
         "cmd": "grep -rhm5 -E 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null; echo \"RC=$?\"",
         "judge": _scan_empty_rc,
         "suggestion": "移除 sudoers 中的 NOPASSWD 配置，要求提权时重新认证"},
        {"name": "su 提权仅允许 wheel/sudo 组使用",
         "cmd": "grep -rhE 'pam_wheel' /etc/pam.d/su 2>/dev/null",
         "judge": _has(r"pam_wheel"),
         "suggestion": "在 /etc/pam.d/su 中启用 pam_wheel 限制 su 使用范围"},
    ],
    "L131": [
        {"name": "auditd 服务处于运行状态",
         "cmd": "systemctl is-active auditd 2>/dev/null || echo INACTIVE",
         "judge": _has(r"^active$"),
         "suggestion": "启动 auditd 并设置开机自启"},
        {"name": "审计规则覆盖命令执行与关键文件",
         "cmd": "auditctl -l 2>/dev/null | grep -E 'execve|EXECVE|/etc/passwd|/etc/shadow' | head -5",
         "judge": _has(r"execve|/etc/passwd|/etc/shadow"),
         "suggestion": "通过 auditctl 添加 execve 及关键文件访问审计规则"},
        {"name": "rsyslog 服务处于运行状态",
         "cmd": "systemctl is-active rsyslog 2>/dev/null || echo INACTIVE",
         "judge": _has(r"^active$"),
         "suggestion": "启动 rsyslog 并设置开机自启"},
    ],
    "L132": [
        {"name": "审计日志文件权限受限（不高于 640）",
         "cmd": "stat -c '%a %n' /var/log/audit/audit.log /var/log/secure /var/log/auth.log 2>/dev/null",
         "judge": _modes(0o640),
         "suggestion": "将审计日志权限设置为 640 及以下并限定属组"},
        {"name": "审计规则已锁定为不可修改",
         "cmd": "auditctl -s 2>/dev/null | grep -E '^enabled'",
         "judge": _has(r"enabled\s+2"),
         "suggestion": "在 audit.rules 末尾添加 -e 2 锁定审计规则"},
        {"name": "日志已配置远程转发",
         "cmd": "grep -rhE '^[[:space:]]*\\*\\.\\*[[:space:]]+@@?' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null | head -3",
         "judge": _has(r"@@?"),
         "suggestion": "在 rsyslog 中配置 *.* @@日志服务器地址 实现远程日志备份"},
    ],
    "L133": [
        {"name": "日志轮转留存周期不少于 180 天",
         "cmd": "grep -rhE '^[[:space:]]*(rotate|maxage|daily|weekly|monthly)' /etc/logrotate.conf /etc/logrotate.d/ 2>/dev/null | head -20",
         "judge": _log_retention,
         "suggestion": "设置 logrotate 每日轮转且 rotate 180（或每周 rotate 26）"},
        {"name": "审计日志保留数量满足 6 个月",
         "cmd": "grep -E '^(num_logs|max_log_file_action)' /etc/audit/auditd.conf 2>/dev/null",
         "judge": _audit_retention,
         "suggestion": "设置 num_logs 6 及以上，或 max_log_file_action = keep_logs"},
    ],
    "L141": [
        {"name": "未安装 telnet/rsh/tftp 等高风险组件",
         "cmd": "rpm -qa 2>/dev/null | grep -Ei '^(telnet|rsh|tftp|ypbind|talk)' | head -5; dpkg -l 2>/dev/null | grep -E '^ii +(telnet|rsh|tftp|ypbind|talk)' | head -5; echo PKG_SCAN_DONE",
         "judge": _list_empty("PKG_SCAN_DONE"),
         "suggestion": "卸载 telnet、rsh、tftp、ypbind 等非必要组件"},
        {"name": "系统以最小化命令行模式运行",
         "cmd": "systemctl get-default 2>/dev/null",
         "judge": _has(r"multi-user\.target|runlevel3\.target"),
         "suggestion": "执行 systemctl set-default multi-user.target 关闭图形界面"},
    ],
    "L142": [
        {"name": "存在系统补丁管理工具",
         "cmd": "command -v dnf yum apt-get zypper 2>/dev/null; echo PKG_MGR_DONE",
         "judge": _list_has("PKG_MGR_DONE"),
         "suggestion": "使用 dnf/yum/apt 等包管理工具统一管理补丁"},
        {"name": "无待安装的安全补丁",
         "cmd": "if command -v dnf >/dev/null 2>&1; then echo PENDING=$(dnf -q check-update --security 2>/dev/null | grep -cE '^[a-zA-Z0-9]'); "
                "elif command -v yum >/dev/null 2>&1; then echo PENDING=$(yum -q check-update --security 2>/dev/null | grep -cE '^[a-zA-Z0-9]'); "
                "elif command -v apt-get >/dev/null 2>&1; then echo PENDING=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst .*security'); "
                "else echo NO_PKG_MANAGER; fi",
         "judge": _pending_patches, "timeout": 60,
         "suggestion": "及时安装安全补丁，并在测试环境验证后上线"},
    ],
    "L143": [
        {"name": "未监听 telnet/ftp 等高风险端口",
         "cmd": "ss -lnt 2>/dev/null | grep -E ':(21|23|513|514)[[:space:]]' || echo NO_RISK_PORT",
         "judge": _has(r"NO_RISK_PORT"),
         "suggestion": "关闭 21/23/513/514 等高风险端口"},
        {"name": "监听端口数量不超过 50 个",
         "cmd": "ss -lnt 2>/dev/null | tail -n +2 | wc -l",
         "judge": _le_count(50),
         "suggestion": "梳理并关闭非业务必需的监听端口"},
    ],
    "L144": [
        {"name": "已安装主机防恶意代码软件",
         "cmd": "command -v clamscan freshclam 2>/dev/null; pgrep -l 'clamd|freshclam|huorong|360|safedog' 2>/dev/null; echo AV_SCAN_DONE",
         "judge": _list_has("AV_SCAN_DONE"),
         "suggestion": "安装主机防护/防病毒软件（如 ClamAV、HIDS 客户端）"},
        {"name": "防恶意代码服务处于运行状态",
         "cmd": "systemctl is-active clamav-daemon clamd@scan 2>/dev/null | grep -x active || echo NOT_RUNNING",
         "judge": _has(r"^active$"),
         "suggestion": "启动防病毒服务并设置开机自启"},
        {"name": "病毒特征库在 7 天内更新",
         "cmd": "stat -c '%Y' /var/lib/clamav/*.cvd /var/lib/clamav/*.cld 2>/dev/null; echo DB_SCAN_DONE",
         "judge": _recent_ts(7, "DB_SCAN_DONE"),
         "suggestion": "配置 freshclam 定时更新病毒特征库"},
    ],
    "L145": [
        {"name": "已部署入侵检测/文件完整性监控组件",
         "cmd": "command -v aide tripwire 2>/dev/null; ls /var/ossec/bin/ossec-control /opt/ossec/bin/ossec-control 2>/dev/null; pgrep -l 'wazuh|ossec|aide' 2>/dev/null; echo HIDS_SCAN_DONE",
         "judge": _list_has("HIDS_SCAN_DONE"),
         "suggestion": "部署 AIDE/Tripwire/Wazuh 等 HIDS 或文件完整性监控工具"},
        {"name": "关键文件变更已纳入审计监控",
         "cmd": "auditctl -l 2>/dev/null | grep -E '/etc/passwd|/etc/shadow|/etc/sudoers|/etc/ssh' | head -5",
         "judge": _has(r"/etc/(passwd|shadow|sudoers|ssh)"),
         "suggestion": "对 /etc/passwd、/etc/shadow、/etc/sudoers 等配置审计监控"},
        {"name": "近 30 天存在入侵告警记录",
         "cmd": "find /var/ossec/logs /var/log/aide /var/log/wazuh -type f -newermt '-30 days' 2>/dev/null | head -5; echo ALERT_SCAN_DONE",
         "judge": _list_has("ALERT_SCAN_DONE"),
         "suggestion": "确认入侵检测组件持续产生并上报告警日志"},
    ],
    "L151": [
        {"name": "SELinux 或 AppArmor 处于强制模式",
         "cmd": "getenforce 2>/dev/null; aa-status 2>/dev/null | head -5; echo MAC_SCAN_DONE",
         "judge": _has(r"Enforcing|profiles are in enforce mode"),
         "suggestion": "将 SELinux 设置为 enforcing，或启用 AppArmor 强制模式"},
    ],
    "L161": [
        {"name": "已部署完整性校验工具（AIDE/Tripwire）",
         "cmd": "command -v aide tripwire 2>/dev/null; echo TOOL_DONE",
         "judge": _list_has("TOOL_DONE"),
         "suggestion": "安装 AIDE 或 Tripwire 对重要文件做完整性校验"},
        {"name": "存在定期完整性校验任务",
         "cmd": "grep -rlE 'aide|tripwire|sha256sum|md5sum' /etc/cron* /etc/systemd/system 2>/dev/null | head -5; echo JOB_DONE",
         "judge": _list_has("JOB_DONE"),
         "suggestion": "配置定时任务对重要数据进行哈希校验"},
        {"name": "SSH 传输采用强完整性算法（HMAC-SHA2）",
         "cmd": "sshd -T 2>/dev/null | grep -i '^macs'",
         "judge": _ssh_algorithms,
         "suggestion": "在 sshd_config 中仅启用 hmac-sha2 系列完整性算法"},
    ],
    "L171": [
        {"name": "已安装本地备份工具",
         "cmd": "command -v rsync borg restic duplicity 2>/dev/null; echo TOOL_DONE",
         "judge": _list_has("TOOL_DONE"),
         "suggestion": "安装 rsync/borg/restic/duplicity 等备份工具"},
        {"name": "存在定期备份任务（cron/systemd timer）",
         "cmd": "grep -rlE 'rsync|borg|restic|duplicity|backup' /etc/cron* /etc/systemd/system 2>/dev/null | head -5; echo JOB_DONE",
         "judge": _list_has("JOB_DONE"),
         "suggestion": "配置每日备份定时任务并记录执行日志"},
        {"name": "近 7 天存在备份产物或备份日志",
         "cmd": "find /var/backups /backup /data/backup /opt/backup -maxdepth 3 -type f -newermt '-7 days' 2>/dev/null | head -5; echo DATA_DONE",
         "judge": _list_has("DATA_DONE"),
         "suggestion": "确认备份任务实际执行并保留可验证的备份文件"},
    ],
    "L172": [
        {"name": "配置了远程/异地备份目标",
         "cmd": "grep -rE 'rsync .*:|scp .*@|borg::|restic|s3://|oss://' /etc/cron* /etc/systemd/system /etc/backup* 2>/dev/null | head -5; echo CFG_DONE",
         "judge": _list_has("CFG_DONE"),
         "suggestion": "配置异地备份目标（远程 rsync/borg/restic 或对象存储）"},
        {"name": "近 30 天存在异地备份执行记录",
         "cmd": "find /var/log -maxdepth 2 -iname '*backup*' -type f -newermt '-30 days' 2>/dev/null | head -5; grep -rhE 'rsync|scp|borg|restic' /var/log/backup* 2>/dev/null | tail -3; echo LOG_DONE",
         "judge": _list_has("LOG_DONE"),
         "suggestion": "保留异地备份传输日志并定期核查"},
        {"name": "异地备份使用加密传输通道",
         "cmd": "grep -rE 'ssh|sftp|scp|tls|https|gpg|encrypt' /etc/cron* /etc/backup* 2>/dev/null | head -3; echo ENC_DONE",
         "judge": _list_has("ENC_DONE"),
         "suggestion": "通过 SSH/HTTPS/GPG 等加密方式传输和存储备份数据"},
    ],
    "L181": [
        {"name": "配置临时目录定期清理",
         "cmd": "systemctl list-timers --all 2>/dev/null | grep -Ei 'tmpfiles|clean'; grep -rhE 'tmpwatch|tmpreaper|systemd-tmpfiles' /etc/cron* 2>/dev/null | head -3; echo TMP_DONE",
         "judge": _list_has("TMP_DONE"),
         "suggestion": "启用 systemd-tmpfiles-clean.timer 或 tmpwatch 定期清理临时文件"},
        {"name": "交换分区未明文存储敏感数据",
         "cmd": "swapon --show=NAME,TYPE 2>/dev/null; lsblk -o NAME,TYPE,FSTYPE 2>/dev/null | grep -iE 'swap|crypt|luks'; echo SWAP_SCAN_DONE",
         "judge": _swap_encrypted("SWAP_SCAN_DONE"),
         "suggestion": "使用加密交换分区，或禁用交换分区避免敏感数据落盘"},
    ],
    "L191": [
        {"name": "时间同步服务处于运行状态",
         "cmd": "systemctl is-active chronyd ntpd systemd-timesyncd 2>/dev/null | grep -x active || echo NOT_RUNNING",
         "judge": _has(r"^active$"),
         "suggestion": "启动 chronyd/ntpd/systemd-timesyncd 并设置开机自启"},
        {"name": "系统时间已成功同步",
         "cmd": "timedatectl 2>/dev/null | grep -E 'System clock synchronized|NTP service'; chronyc tracking 2>/dev/null | grep -E 'Leap status' | head -2; echo TIME_DONE",
         "judge": _has(r"synchronized:\s*yes|Leap status\s*:\s*Normal|NTP service:\s*active"),
         "suggestion": "将时间同步到统一 NTP 服务器，保证日志时间可比对"},
    ],
    "L192": [
        {"name": "日志已转发至集中日志平台",
         "cmd": "grep -rhE '^[[:space:]]*[^#].*@@?' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null | head -3; echo REMOTE_DONE",
         "judge": _list_has("REMOTE_DONE"),
         "suggestion": "配置 rsyslog 将日志转发至集中日志平台"},
        {"name": "已部署日志采集 Agent",
         "cmd": "pgrep -l 'filebeat|fluentd|fluent-bit|logstash|vector' 2>/dev/null; echo AGENT_DONE",
         "judge": _list_has("AGENT_DONE"),
         "suggestion": "部署 Filebeat/Fluentd 等日志采集组件并接入平台"},
        {"name": "journald 日志持久化存储",
         "cmd": "grep -E '^[[:space:]]*Storage' /etc/systemd/journald.conf 2>/dev/null; echo JOURNAL_DONE",
         "judge": _has(r"Storage\s*=\s*persistent"),
         "suggestion": "设置 journald Storage=persistent 避免重启后日志丢失"},
    ],
    "L193": [
        {"name": "关闭 IP 转发",
         "cmd": "sysctl -n net.ipv4.ip_forward 2>/dev/null",
         "judge": _sysctl_equals(0),
         "suggestion": "设置 net.ipv4.ip_forward = 0（非路由设备）"},
        {"name": "开启 SYN Cookie 防护",
         "cmd": "sysctl -n net.ipv4.tcp_syncookies 2>/dev/null",
         "judge": _sysctl_equals(1),
         "suggestion": "设置 net.ipv4.tcp_syncookies = 1"},
        {"name": "限制内核指针与 dmesg 访问",
         "cmd": "sysctl -n kernel.dmesg_restrict kernel.kptr_restrict 2>/dev/null",
         "judge": _all_at_least(1),
         "suggestion": "设置 kernel.dmesg_restrict = 1、kernel.kptr_restrict = 1"},
        {"name": "启用地址空间随机化",
         "cmd": "sysctl -n kernel.randomize_va_space 2>/dev/null",
         "judge": _sysctl_equals(2),
         "suggestion": "设置 kernel.randomize_va_space = 2"},
        {"name": "限制核心转储",
         "cmd": "sysctl -n fs.suid_dumpable 2>/dev/null; ulimit -c 2>/dev/null",
         "judge": _core_dump_ok,
         "suggestion": "设置 fs.suid_dumpable = 0，并在 limits.conf 中限制 core dump"},
    ],
}


def normalize_code(code):
    return re.sub(r"[^A-Za-z0-9]", "", code or "").upper()


def get_rules(control_code):
    return RULES.get(normalize_code(control_code))


def _aggregate_status(subs):
    p = sum(1 for s in subs if s["status"] == PASS)
    f = sum(1 for s in subs if s["status"] == FAIL)
    u = sum(1 for s in subs if s["status"] == UNKNOWN)
    if p == 0 and f == 0:
        return "待人工确认"
    if f == 0 and u == 0:
        return PASS
    if f > 0 and p == 0:
        return FAIL
    return "部分符合"


def _sub_result(rule, output):
    ok = rule["judge"](output)
    if ok is None:
        status = UNKNOWN
        detail = "未读取到该配置项（可能未配置或当前账号无读取权限），无法自动判定是否符合"
        suggestion = "请人工登录主机核查；若确认未配置，建议：" + rule["suggestion"]
    elif ok:
        status = PASS
        detail = (output or "").strip()[:300] or "已满足要求"
        suggestion = ""
    else:
        status = FAIL
        detail = (output or "").strip()[:300] or "未检测到符合要求的配置"
        suggestion = rule["suggestion"]
    return {
        "name": rule["name"],
        "status": status,
        "detail": detail,
        "suggestion": suggestion,
    }


def _summary_text(asset_reports):
    all_subs = [s for a in asset_reports for s in a["sub_checks"]]
    p = [s["name"] for s in all_subs if s["status"] == PASS]
    f = [s["name"] for s in all_subs if s["status"] == FAIL]
    u = [s["name"] for s in all_subs if s["status"] == UNKNOWN]
    parts = [f"自动检查 {len(all_subs)} 项子要求：符合 {len(p)} 项、不符合 {len(f)} 项、无法判定 {len(u)} 项"]
    if p:
        parts.append("符合项：" + "、".join(p[:8]) + ("等" if len(p) > 8 else ""))
    if f:
        parts.append("不符合项：" + "、".join(f[:8]) + ("等" if len(f) > 8 else ""))
    if u:
        parts.append("需人工确认：" + "、".join(u[:8]) + ("等" if len(u) > 8 else ""))
        parts.append("无法判定表示未读取到相关配置或命令无输出，请人工登录主机核查，"
                     "若确认未配置可按各子项整改建议处理")
    return "；".join(parts) + "。"


def check_control(control_code, targets):
    """对单个检查项执行自动检查，返回可直接存入 auto_result 的结构。"""
    rules = get_rules(control_code)
    checked_at = time.strftime("%Y-%m-%d %H:%M:%S")
    if not rules:
        return {
            "control_code": control_code,
            "checked_at": checked_at,
            "status": "待人工确认",
            "summary": "该检查项暂未配置自动检测规则，需人工测评。",
            "counts": {PASS: 0, FAIL: 0, UNKNOWN: 0},
            "assets": [],
        }

    asset_reports = []
    for target in targets:
        host = target.get("host") or target.get("ip_address") or "本机"
        client, err = connect_ssh(target, {})
        if client is None and not err and platform.system() != "Linux":
            err = f"本机为 {platform.system()} 环境，无法执行 Linux 主机基线检查"
        if err:
            asset_reports.append({
                "asset_id": target.get("asset_id"),
                "asset_name": target.get("name") or host,
                "host": host,
                "status": "待人工确认",
                "error": err,
                "sub_checks": [],
            })
            continue
        subs = []
        try:
            for rule in rules:
                output = run_cmd(client, rule["cmd"], timeout=rule.get("timeout", 20))
                subs.append(_sub_result(rule, output))
        finally:
            if client is not None:
                client.close()
        asset_reports.append({
            "asset_id": target.get("asset_id"),
            "asset_name": target.get("name") or host,
            "host": host,
            "status": _aggregate_status(subs),
            "error": None,
            "sub_checks": subs,
        })

    if not asset_reports:
        return {
            "control_code": control_code,
            "checked_at": checked_at,
            "status": "待人工确认",
            "summary": "测评项目未关联可检查资产，无法执行自动检查。",
            "counts": {PASS: 0, FAIL: 0, UNKNOWN: 0},
            "assets": [],
        }

    all_subs = [s for a in asset_reports for s in a["sub_checks"]]
    if not all_subs:
        errors = "；".join(f"{a['host']}: {a['error']}" for a in asset_reports if a["error"])
        return {
            "control_code": control_code,
            "checked_at": checked_at,
            "status": "待人工确认",
            "summary": f"资产无法连接或缺少登录凭据，自动检查未执行。{errors}"
                       "请检查资产 SSH 连接配置（端口、账号密码、防火墙）后重试。",
            "counts": {PASS: 0, FAIL: 0, UNKNOWN: 0},
            "assets": asset_reports,
        }

    counts = {
        PASS: sum(1 for s in all_subs if s["status"] == PASS),
        FAIL: sum(1 for s in all_subs if s["status"] == FAIL),
        UNKNOWN: sum(1 for s in all_subs if s["status"] == UNKNOWN),
    }
    return {
        "control_code": control_code,
        "checked_at": checked_at,
        "status": _aggregate_status(all_subs),
        "summary": _summary_text(asset_reports),
        "counts": counts,
        "assets": asset_reports,
    }
