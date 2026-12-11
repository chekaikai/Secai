"""内置规则引擎：无外部模型时的 AI 兜底能力。"""

SEVERITY_DESC = {
    "critical": "该漏洞危害等级为严重，攻击者可轻易利用并可能直接控制目标系统，造成重大损失，应作为最高优先级立即处置。",
    "high": "该漏洞危害等级为高危，存在被远程利用或导致敏感数据泄露的较大风险，应尽快处置。",
    "medium": "该漏洞危害等级为中危，在特定条件下可被利用，建议结合资产重要性安排修复计划。",
    "low": "该漏洞危害等级为低危，利用条件苛刻或影响有限，可纳入常规加固清单处理。",
    "info": "该问题属于信息提示级别，不构成直接安全威胁，但建议纳入加固建议。",
}

RISK_MAP = {
    "critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示",
}

SOLUTION_RULES = [
    {"keys": ["nginx"], "solutions": "升级 Nginx 至官方最新稳定版本，并检查相关配置项；必要时启用 WAF 加固。"},
    {"keys": ["apache", "httpd"], "solutions": "升级 Apache 至最新版本，禁用不安全的模块与目录列表，配置访问控制。"},
    {"keys": ["openssh", "ssh"], "solutions": "升级 OpenSSH 至最新版本，禁用 root 直接登录和密码登录，启用密钥认证并限制来源 IP。"},
    {"keys": ["redis"], "solutions": "为 Redis 设置强口令（requirepass），绑定内网地址，禁止危险命令，以低权限用户运行。"},
    {"keys": ["mysql", "数据库"], "solutions": "限制数据库访问来源，使用强口令，最小化账号权限，开启审计日志。"},
    {"keys": ["默认口令", "弱口令", "口令"], "solutions": "更换默认/弱口令为高强度口令，启用账号锁定策略，并定期更换。"},
    {"keys": ["敏感路径", "信息泄露", ".git", "备份文件"], "solutions": "移除或限制敏感路径访问权限，禁止将备份、源码等文件置于 Web 根目录。"},
    {"keys": ["响应头", "x-frame", "csp", "hsts", "x-content"], "solutions": "在 Web 服务器统一配置安全响应头（X-Frame-Options、CSP、HSTS、X-Content-Type-Options）。"},
    {"keys": ["中间件版本", "版本暴露"], "solutions": "隐藏 Server 头中的版本信息，避免暴露中间件具体版本。"},
    {"keys": ["telnet"], "solutions": "禁用 Telnet，改用 SSH/SFTP 等加密传输协议。"},
    {"keys": ["未授权", "开放"], "solutions": "关闭非必要对外开放端口，配置网络访问控制（ACL），减少攻击面。"},
]

# 按风险等级给出的分步修复模板（solution 为 1.x 级步骤，通用加固为 2/3 级步骤）
FIX_STEPS_TEMPLATE = {
    "critical": [
        "立即在可回滚的前提下实施修复，必要时先通过防火墙/ACL 临时隔离受影响资产，阻断外部访问。",
        "升级受影响组件至官方安全版本，或安装官方补丁。",
        "加固相关配置（关闭无关端口与服务、禁用高危功能、收敛暴露面）。",
        "复测验证：重新扫描确认漏洞消失，并观察业务是否受影响。",
    ],
    "high": [
        "尽快升级受影响组件至官方安全版本，或安装官方补丁。",
        "如暂时无法升级，先通过访问控制限制受影响服务的暴露范围。",
        "加固相关配置并复查其他同类资产。",
        "复测验证并跟踪整改闭环。",
    ],
    "medium": [
        "结合资产重要性安排修复计划，升级组件至安全版本。",
        "收敛暴露面：关闭非必要端口，配置访问控制（ACL）。",
        "复查同类资产，统一加固。",
    ],
    "low": [
        "纳入常规加固清单处理，升级组件至安全版本。",
        "关闭非必要端口与服务，收敛攻击面。",
    ],
    "info": [
        "纳入安全加固建议，后续版本升级或维护窗口处理。",
    ],
}


def _cvss_to_level(cvss):
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0:
        return "low"
    return "info"


def analyze_vulnerability(input_data: dict, evidence: list = None) -> dict:
    title = input_data.get("title") or "未知漏洞"
    cve = input_data.get("cve_id") or "N/A"
    severity = input_data.get("severity")
    cvss = input_data.get("cvss_score")
    component = input_data.get("affected_component") or "受影响组件未知"
    evidence_text = input_data.get("evidence") or "无"
    asset = input_data.get("asset_name") or input_data.get("asset_ip") or "未知资产"
    # 扫描器产出的精确修复方案优先使用
    scanner_solution = (input_data.get("solution") or "").strip()

    if not severity:
        severity = _cvss_to_level(cvss) or "low"
    risk = RISK_MAP.get(severity, severity)

    solution = scanner_solution
    if not solution:
        haystack = f"{title} {component} {cve}"
        for rule in SOLUTION_RULES:
            if any(k.lower() in haystack.lower() for k in rule["keys"]):
                solution = rule["solutions"]
                break
    if not solution:
        solution = "建议升级受影响组件至官方安全版本，最小化暴露面，配置访问控制，并安排专人复核修复结果。"

    # 生成分步修复指引（按风险等级）
    fix_steps = FIX_STEPS_TEMPLATE.get(severity, FIX_STEPS_TEMPLATE["low"])
    if scanner_solution:
        fix_steps[0] = f"核心修复动作：{scanner_solution}（如与业务冲突，先评估影响再实施）。"

    priority = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "info": "P4"}.get(severity, "P3")

    kb_note = ""
    if evidence:
        kb_note = "参考知识库依据：" + "；".join(e["title"] for e in evidence[:3])

    return {
        "summary": f"{title}（CVE: {cve}）影响资产 {asset}，涉及组件 {component}。",
        "risk_level": severity,
        "risk_label": risk,
        "cvss_score": cvss,
        "impact": SEVERITY_DESC.get(severity, SEVERITY_DESC["info"]),
        "attack_analysis": f"扫描证据：{evidence_text[:300]}。结合受影响组件版本与暴露情况，该漏洞存在被利用的可能。",
        "false_positive_likelihood": "中低" if severity in ("high", "critical") else "中",
        "verification_needed": "建议结合业务场景人工复核，确认组件版本与可达性后确定修复方案。",
        "solution": solution,
        "fix_steps": fix_steps,
        "priority": priority,
        "knowledge_basis": kb_note,
    }


def analyze_baseline(input_data: dict, evidence: list = None) -> dict:
    config_text = input_data.get("config_text") or ""
    risks = []
    lines = [l.strip() for l in config_text.splitlines() if l.strip()]
    for line in lines:
        if "PermitRootLogin" in line and "yes" in line.lower():
            risks.append({"item": "SSH 允许 root 直接登录", "risk": "高",
                          "suggestion": "设置 PermitRootLogin no，限制 root 远程登录"})
        if "PasswordAuthentication" in line and "yes" in line.lower():
            risks.append({"item": "SSH 启用密码登录", "risk": "中",
                          "suggestion": "设置 PasswordAuthentication no，改用密钥认证"})
        if "MaxAuthTries" in line:
            try:
                n = int(re_search_number(line))
                if n > 4:
                    risks.append({"item": "SSH 认证尝试次数过多", "risk": "低",
                                  "suggestion": "设置 MaxAuthTries 4 以内，配合账号锁定策略"})
            except Exception:
                pass
    if not risks:
        risks.append({"item": "配置整体符合基础基线", "risk": "低",
                      "suggestion": "建议结合完整基线标准进一步核验"})
    return {
        "summary": f"对提交的安全配置进行了基线分析，共发现 {len(risks)} 项需要关注的内容。",
        "risks": risks,
        "recommendations": "建议逐项对照安全基线标准进行加固，加固前评估对业务的潜在影响。",
    }


def re_search_number(line):
    import re
    m = re.search(r"MaxAuthTries\s+(\d+)", line)
    return m.group(1) if m else "0"


def analyze_compliance(input_data: dict, evidence: list = None) -> dict:
    project_name = input_data.get("project_name") or "测评项目"
    overall = input_data.get("overall_score")
    progress = input_data.get("progress")
    stats = input_data.get("category_stats") or []
    noncompliant = input_data.get("noncompliant_controls") or []

    weak_cats = [s for s in stats if s.get("compliance_rate", 100) < 70]
    gap_summary = f"项目 {project_name} 当前总体符合率为 {overall}%，检查进度 {progress}%。"
    if weak_cats:
        gap_summary += "以下分类符合率低于 70%：" + "、".join(
            f"{s['category']}({s['compliance_rate']}%)" for s in weak_cats[:5]
        ) + "。"
    else:
        gap_summary += "各分类符合率总体良好，建议继续完善证据材料。"

    suggestions = [
        f"共有 {len(noncompliant)} 项检查项未达到完全符合，优先整改高风险等级项。",
        "补齐不符合项的整改计划和证据材料，定期复查整改效果。",
        "对部分符合的检查项识别差距所在，针对性加固。",
        "建议按照等保 2.0 标准对整改后的系统进行复测验证。",
    ]
    if weak_cats:
        suggestions.insert(0, "优先提升薄弱分类：" + "、".join(s["category"] for s in weak_cats[:3]))

    return {
        "gap_summary": gap_summary,
        "overall_score": overall,
        "progress": progress,
        "weak_categories": [s["category"] for s in weak_cats],
        "suggestions": suggestions,
        "noncompliant_count": len(noncompliant),
    }


def generate_report(input_data: dict, evidence: list = None) -> dict:
    return {
        "title": input_data.get("title") or "安全总结报告",
        "content": "基于平台数据汇总的安全分析总结报告内容。",
        "summary": "建议结合漏洞整改、等保差距与资产风险情况进行整体安全态势评估。",
    }


def analyze_correlation(input_data: dict, evidence: list = None) -> dict:
    """AI 漏洞关联分析：识别同一资产/风险链上的关联漏洞并给出处置优先级。

    输入：asset_name/asset_ip + 该资产漏洞列表（title/severity/cve/component）。
    """
    asset = input_data.get("asset_name") or input_data.get("asset_ip") or "未知资产"
    vulns = input_data.get("vulnerabilities") or []

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    vulns_sorted = sorted(vulns, key=lambda v: sev_order.get(v.get("severity", "info"), 9))

    chains = []
    high_count = sum(1 for v in vulns if v.get("severity") in ("critical", "high"))
    for v in vulns_sorted[:8]:
        title = v.get("title") or ""
        comp = (v.get("affected_component") or "").lower()
        severity = v.get("severity", "info")
        # 简单风险链推断：相同组件 / 相同 CVE 前缀 / 高可利用入口服务
        related = []
        for other in vulns:
            if other.get("id") == v.get("id"):
                continue
            o_comp = (other.get("affected_component") or "").lower()
            if comp and comp == o_comp:
                related.append(other.get("title") or "")
            elif (v.get("cve_id") or "").startswith((other.get("cve_id") or "")[:9]) and \
                 (other.get("cve_id") or "").startswith((v.get("cve_id") or "")[:9]):
                related.append(other.get("title") or "")
            if len(related) >= 3:
                break
        chains.append({
            "id": v.get("id"),
            "title": title,
            "severity": severity,
            "related_to": related[:3],
        })

    priority_advice = "先处置高危/严重漏洞（尤其边界入口服务、数据库与中间件）"
    if high_count == 0:
        priority_advice = "该资产无高危/严重漏洞，可按计划纳入常规加固"

    return {
        "summary": f"资产 {asset} 共关联 {len(vulns)} 个漏洞，其中高危及以上 {high_count} 个。",
        "asset": asset,
        "total": len(vulns),
        "high_critical_count": high_count,
        "chains": chains,
        "risk_chains": [
            {
                "name": "入口服务风险链",
                "desc": "边界/入口服务漏洞若与中间件或数据库漏洞叠加，可能形成完整攻击链。",
            },
            {
                "name": "横向移动风险",
                "desc": "存在系统补丁缺失与弱口令问题时，攻击者易利用进行横向移动。",
            },
        ],
        "priority_advice": priority_advice,
        "recommendations": [
            "优先修复入口服务、数据库与中间件上的高危漏洞，阻断攻击链首环。",
            "同一组件的多个关联漏洞可一次性升级组件整体修复，避免遗漏。",
            "修复后重新扫描并复测，确认漏洞闭环。",
        ],
    }


def chat_answer(question: str, evidence: list = None, context: dict = None) -> dict:
    q = question.lower()
    vuln_context = (context or {}).get("vuln_context") or ""
    has_vulns = "未修复漏洞" in vuln_context
    answer = None
    if "高危" in q or "漏洞" in q:
        if has_vulns:
            answer = "平台当前存在以下未修复漏洞，请优先处理：\n" + vuln_context
        else:
            answer = "高危漏洞通常指 CVSS 评分较高、存在远程利用风险的漏洞，建议优先修复并对相关资产进行复测，确认修复后关闭工单。"
    elif "ssh" in q or "ssh 安全" in q:
        answer = "SSH 加固要点：禁止 root 直接登录、禁用密码登录改用密钥认证、限制 MaxAuthTries、启用 fail2ban、限制来源 IP，并及时升级 OpenSSH 版本。"
    elif "整改" in q or "修复" in q or "修复建议" in q:
        if has_vulns:
            answer = "基于平台漏洞数据，整改修复建议如下：\n" + vuln_context
        else:
            answer = "整改闭环流程：确认漏洞 → 制定整改方案并分配责任人 → 实施修复 → 复测验证 → 关闭漏洞。平台支持整改工单、复测和关闭全流程管理。"
    elif "等保" in q or "测评" in q:
        answer = "等保 2.0 三级测评覆盖十大分类：安全物理环境、通信网络、区域边界、计算环境、管理中心、管理制度、管理机构、管理人员、建设管理、运维管理，需结合自动化检查与人工测评。"
    else:
        if has_vulns:
            answer = "平台最近发现的未修复漏洞如下，请结合修复建议安排整改：\n" + vuln_context
        elif evidence:
            answer = "根据知识库检索到的相关内容：" + evidence[0].get("content", "")
        else:
            answer = "抱歉，当前问题未匹配到明确答案。可咨询漏洞修复、SSH 加固、等保测评、整改闭环等方向，或提供更多上下文。"
    if evidence:
        basis = "参考依据：" + "；".join(e["title"] for e in evidence[:3])
    else:
        basis = ""
    return {"answer": answer, "knowledge_basis": basis}
