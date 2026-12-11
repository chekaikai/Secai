"""CVE 知识库示例数据（Phase 1 内置种子）。

内置 30+ 个知名 CVE，用于打通「CVE 知识库 → 漏洞详情」链路。
生产接入 NVD 全量后本脚本仍幂等，只补缺失记录。

用法：python backend/scripts/seed_cve.py
"""

import os
import sys
from datetime import datetime

sys.path[:0] = [os.path.join(os.path.dirname(__file__), "..", ".."),
                os.path.join(os.path.dirname(__file__), "..", "..", "compliance")]

from backend.app.core.database import SessionLocal
from backend.app.models.cve import Cve, CveCpe

# (cve_id, title, cvss, severity, cwe, published, vendor, product, 起始版本, 修复版本)
SEED = [
    ("CVE-2021-44228", "Apache Log4j2 JNDI 远程代码执行（Log4Shell）", 10.0, "critical",
     "CWE-502", "2021-12-10", "apache", "log4j", "2.0", "2.15.0"),
    ("CVE-2024-6387", "OpenSSH 信号处理竞争条件导致远程代码执行（regreSSHion）", 8.1, "high",
     "CWE-364", "2024-07-01", "openbsd", "openssh", "8.5", "9.8"),
    ("CVE-2022-3602", "OpenSSL X.509 邮件地址缓冲区溢出", 8.8, "high",
     "CWE-787", "2022-11-01", "openssl", "openssl", "3.0.0", "3.0.7"),
    ("CVE-2021-3711", "OpenSSL SM2 解密缓冲区溢出", 9.8, "critical",
     "CWE-787", "2021-08-24", "openssl", "openssl", "1.1.1", "1.1.1l"),
    ("CVE-2023-4911", "glibc 动态加载器本地提权（Looney Tunables）", 7.8, "high",
     "CWE-787", "2023-10-03", "gnu", "glibc", "2.34", "2.38"),
    ("CVE-2021-3156", "sudo 堆溢出本地提权（Baron Samedit）", 7.8, "high",
     "CWE-122", "2021-01-26", "sudo", "sudo", "1.8.2", "1.9.5p2"),
    ("CVE-2021-4034", "polkit pkexec 本地提权（PwnKit）", 7.8, "high",
     "CWE-787", "2021-11-29", "polkit", "polkit", "0.105", "0.120"),
    ("CVE-2014-0160", "OpenSSL 心跳扩展信息泄露（Heartbleed）", 7.5, "high",
     "CWE-125", "2014-04-07", "openssl", "openssl", "1.0.1", "1.0.1g"),
    ("CVE-2017-5638", "Apache Struts2 Content-Type OGNL 远程代码执行", 10.0, "critical",
     "CWE-20", "2017-03-07", "apache", "struts", "2.3.5", "2.3.32"),
    ("CVE-2022-22965", "Spring Framework 数据绑定远程代码执行（Spring4Shell）", 9.8, "critical",
     "CWE-94", "2022-04-01", "vmware", "spring_framework", "5.3.0", "5.3.18"),
    ("CVE-2023-34362", "Progress MOVEit Transfer SQL 注入", 9.8, "critical",
     "CWE-89", "2023-06-02", "progress", "moveit_transfer", "2021.0", "2023.0.3"),
    ("CVE-2023-44487", "HTTP/2 Rapid Reset 拒绝服务", 7.5, "high",
     "CWE-400", "2023-10-10", "ietf", "http2", None, None),
    ("CVE-2021-34473", "Microsoft Exchange 服务端请求伪造（ProxyShell）", 9.8, "critical",
     "CWE-918", "2021-07-13", "microsoft", "exchange_server", "2013", None),
    ("CVE-2020-1472", "Windows Netlogon 权限提升（Zerologon）", 10.0, "critical",
     "CWE-330", "2020-08-17", "microsoft", "windows_server", "2008", None),
    ("CVE-2019-0708", "Windows 远程桌面服务远程代码执行（BlueKeep）", 9.8, "critical",
     "CWE-416", "2019-05-14", "microsoft", "windows", "7", None),
    ("CVE-2017-0144", "Windows SMBv1 远程代码执行（EternalBlue）", 8.1, "high",
     "CWE-20", "2017-03-16", "microsoft", "windows", "7", None),
    ("CVE-2024-1086", "Linux 内核 nf_tables 释放后重用提权", 7.8, "high",
     "CWE-416", "2024-01-31", "linux", "linux_kernel", "5.14", "6.8"),
    ("CVE-2022-0847", "Linux 内核 Dirty Pipe 本地提权", 7.8, "high",
     "CWE-665", "2022-03-10", "linux", "linux_kernel", "5.8", "5.16.11"),
    ("CVE-2016-5195", "Linux 内核写时复制提权（Dirty COW）", 7.8, "high",
     "CWE-362", "2016-10-19", "linux", "linux_kernel", "2.6", "4.8.3"),
    ("CVE-2023-38408", "OpenSSH ssh-agent 远程代码执行", 9.8, "critical",
     "CWE-665", "2023-07-20", "openbsd", "openssh", "5.5", "9.3p2"),
    ("CVE-2021-42013", "Apache HTTP Server 路径穿越与远程代码执行", 9.8, "critical",
     "CWE-22", "2021-10-07", "apache", "http_server", "2.4.49", "2.4.51"),
    ("CVE-2021-41773", "Apache HTTP Server 路径穿越", 7.5, "high",
     "CWE-22", "2021-10-05", "apache", "http_server", "2.4.49", "2.4.50"),
    ("CVE-2022-26134", "Atlassian Confluence OGNL 注入远程代码执行", 9.8, "critical",
     "CWE-917", "2022-06-03", "atlassian", "confluence_server", "1.3", "7.4.17"),
    ("CVE-2023-22515", "Atlassian Confluence 权限提升", 10.0, "critical",
     "CWE-863", "2023-10-04", "atlassian", "confluence_data_center", "8.0", "8.5.2"),
    ("CVE-2023-46604", "Apache ActiveMQ 反序列化远程代码执行", 10.0, "critical",
     "CWE-502", "2023-10-27", "apache", "activemq", "5.18.0", "5.18.3"),
    ("CVE-2023-4966", "Citrix NetScaler 会话令牌泄露（Citrix Bleed）", 9.4, "critical",
     "CWE-125", "2023-10-10", "citrix", "netscaler_adc", "13.1", "13.1-49.15"),
    ("CVE-2022-1388", "F5 BIG-IP iControl REST 认证绕过", 9.8, "critical",
     "CWE-306", "2022-05-09", "f5", "big-ip_access_policy_manager", "13.1.0", "13.1.4"),
    ("CVE-2024-3094", "XZ Utils 后门（供应链投毒）", 10.0, "critical",
     "CWE-506", "2024-03-29", "tukaani", "xz_utils", "5.6.0", "5.6.2"),
    ("CVE-2024-3400", "Palo Alto Networks PAN-OS 命令注入", 10.0, "critical",
     "CWE-77", "2024-04-12", "paloaltonetworks", "pan-os", "10.2", "10.2.9"),
    ("CVE-2024-21887", "Ivanti Connect Secure 命令注入", 9.1, "critical",
     "CWE-77", "2024-01-10", "ivanti", "connect_secure", "9.1", "9.1r18"),
    ("CVE-2021-21972", "VMware vCenter Server 远程代码执行", 9.8, "critical",
     "CWE-22", "2021-02-24", "vmware", "vcenter_server", "6.5", "6.7"),
    ("CVE-2020-14882", "Oracle WebLogic 控制台远程代码执行", 9.8, "critical",
     "CWE-306", "2020-10-20", "oracle", "weblogic_server", "10.3.6", "12.2.1.4"),
    ("CVE-2023-3519", "Citrix ADC 未授权远程代码执行", 9.8, "critical",
     "CWE-94", "2023-07-19", "citrix", "netscaler_adc", "13.0", "13.1-49.13"),
    ("CVE-2019-11043", "PHP-FPM 远程代码执行", 9.8, "critical",
     "CWE-787", "2019-10-28", "php", "php", "7.1.0", "7.3.11"),
    ("CVE-2021-3129", "Laravel Ignition 远程代码执行", 9.8, "critical",
     "CWE-94", "2021-01-12", "laravel", "laravel", "8.4.2", "8.4.3"),
    ("CVE-2023-42793", "JetBrains TeamCity 认证绕过远程代码执行", 9.8, "critical",
     "CWE-288", "2023-09-19", "jetbrains", "teamcity", "2023.05", "2023.05.4"),
    ("CVE-2024-47575", "Fortinet FortiManager 远程代码执行", 9.8, "critical",
     "CWE-306", "2024-10-23", "fortinet", "fortimanager", "7.0", "7.0.12"),
    ("CVE-2025-0282", "Ivanti Connect Secure 栈溢出远程代码执行", 9.0, "critical",
     "CWE-787", "2025-01-08", "ivanti", "connect_secure", "22.7", "22.7r2.5"),
]


def seed_cve():
    db = SessionLocal()
    created = 0
    try:
        for (cve_id, title, score, severity, cwe, published,
             vendor, product, vstart, vend) in SEED:
            exists = db.query(Cve).filter(Cve.cve_id == cve_id).first()
            if not exists:
                db.add(Cve(
                    cve_id=cve_id, title=title,
                    description=f"{title}。该条目为平台内置示例数据，"
                                f"完整描述请接入 NVD 全量同步后查看。",
                    published_at=datetime.strptime(published, "%Y-%m-%d"),
                    modified_at=datetime.strptime(published, "%Y-%m-%d"),
                    cvss_v3_score=score, severity=severity, cwe_ids=cwe,
                    refs="[]", source="seed",
                ))
                created += 1
            if product and not db.query(CveCpe).filter(CveCpe.cve_id == cve_id).first():
                db.add(CveCpe(cve_id=cve_id, vendor=vendor, product=product,
                              version_start=vstart, version_end=vend,
                              version_start_incl=True, version_end_incl=True))
        db.commit()
        total = db.query(Cve).count()
        print(f"内置 CVE 完成：新增 {created} 条，库中共 {total} 条")
    finally:
        db.close()


if __name__ == "__main__":
    seed_cve()
