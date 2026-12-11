from datetime import datetime

from fastapi import HTTPException
from jinja2 import Environment, FileSystemLoader
from sqlalchemy.orm import Session

from ..models.asset import Asset
from ..models.compliance import ComplianceControl, ComplianceProject
from ..models.scan import ScanResult, ScanTask
from ..models.system import Report
from ..models.vulnerability import Vulnerability
from .audit_service import record_audit

TEMPLATE_DIR = "app/services/report_templates"

_env = Environment(loader=FileSystemLoader(TEMPLATE_DIR))

SEVERITY_LABEL = {
    "critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示",
}
SEVERITY_COLOR = {
    "critical": "#d81e06", "high": "#f5222d", "medium": "#fa8c16",
    "low": "#faad14", "info": "#1890ff",
}

# 报告中等级使用正式表述（第三级），项目内仍按“三级”存储
LEVEL_LABEL = {
    "一级": "第一级", "二级": "第二级", "三级": "第三级",
    "四级": "第四级", "五级": "第五级",
}


def _level_label(value):
    text = (value or "").strip()
    return LEVEL_LABEL.get(text, text or "-")


_env.filters["level_label"] = _level_label


def create_report(db: Session, data, user) -> Report:
    report = Report(
        name=data.name or f"报告-{datetime.now().strftime('%Y%m%d%H%M%S')}",
        report_type=data.report_type,
        scan_task_id=data.scan_task_id,
        compliance_project_id=data.compliance_project_id,
        generated_by=user.id if user else None,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    from ..tasks.report_task import generate_report
    generate_report.delay(report.id)
    record_audit(db, user, "report", "生成报告", "report", report.id, report.name)
    return report


def list_reports(db: Session, page=1, page_size=20, report_type=None):
    query = db.query(Report)
    if report_type:
        query = query.filter(Report.report_type == report_type)
    total = query.count()
    items = query.order_by(Report.id.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def get_report(db: Session, report_id: int) -> Report:
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="报告不存在")
    return report


def generate_report_html(db: Session, report: Report):
    if report.report_type == "vuln_scan":
        content = _vuln_report(db, report.scan_task_id)
    elif report.report_type == "compliance_check":
        content = _compliance_report(db, report.compliance_project_id)
    elif report.report_type == "high_risk":
        content = _high_risk_report(db, report.scan_task_id)
    elif report.report_type == "baseline":
        content = _baseline_report(db, report.scan_task_id)
    elif report.report_type == "compliance_gap":
        content = _gap_report(db, report.compliance_project_id)
    else:
        raise HTTPException(status_code=400, detail="不支持的报告类型")
    report.content_html = content
    report.status = "done"
    db.commit()


def _vuln_report(db: Session, scan_task_id):
    task = db.query(ScanTask).filter(ScanTask.id == scan_task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    assets = []
    results = db.query(ScanResult).filter(ScanResult.scan_task_id == task.id).all()
    asset_ids = set()
    for r in results:
        if r.asset_id:
            asset_ids.add(r.asset_id)
    for aid in asset_ids:
        a = db.query(Asset).filter(Asset.id == aid).first()
        if a:
            assets.append(a)
    vulns = []
    asset_map = {}
    for aid in asset_ids:
        asset_map[aid] = next((a for a in assets if a.id == aid), None)
        vulns.extend(db.query(Vulnerability).filter(Vulnerability.asset_id == aid).all())
    vulns = list({v.id: v for v in vulns}.values())
    # 注入资产展示字段（名称/IP），供模板使用
    for v in vulns:
        a = asset_map.get(v.asset_id)
        v._asset_name = a.name if a else None
        v._asset_ip = a.ip_address if a else None

    severity_counts = {}
    status_counts = {}
    for v in vulns:
        severity_counts[v.severity or "info"] = severity_counts.get(v.severity or "info", 0) + 1
        status_counts[v.status or "open"] = status_counts.get(v.status or "open", 0) + 1

    template = _env.get_template("vuln_report.html")
    return template.render(
        task=task, assets=assets, vulns=vulns,
        severity_label=SEVERITY_LABEL, severity_color=SEVERITY_COLOR,
        severity_counts=severity_counts, status_counts=status_counts,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def _compliance_report(db: Session, project_id):
    project = db.query(ComplianceProject).filter(ComplianceProject.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="测评项目不存在")
    controls = db.query(ComplianceControl).filter(
        ComplianceControl.project_id == project.id
    ).order_by(ComplianceControl.control_code).all()
    categories = {}
    for c in controls:
        cat = categories.setdefault(c.category, {"total": 0, "符合": 0, "部分符合": 0, "不符合": 0, "未检查": 0, "不适用": 0, "rate": 0})
        cat["total"] += 1
        cat[c.status] = cat.get(c.status, 0) + 1
    for cat in categories.values():
        evaluated = cat["total"] - cat["未检查"] - cat["不适用"]
        cat["rate"] = round((cat["符合"] + cat["部分符合"]) / evaluated * 100, 1) if evaluated else 0
    # 为不符合/部分符合项生成整改建议
    for c in controls:
        c.remediation_advice = _remediation_advice(c)
    template = _env.get_template("compliance_report.html")
    return template.render(
        project=project, controls=controls, categories=categories,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def _remediation_advice(control):
    """按分类/风险等级生成通用整改建议（不覆盖人工结论，仅作参考）。"""
    cat = control.category or ""
    risk = control.risk_level or "低"
    name = control.control_name or ""
    base = {
        "安全物理环境": "落实机房物理防护（门禁、监控、消防、供电冗余），定期检查物理设备状态。",
        "安全通信网络": "优化网络架构冗余，启用通信传输加密与可信验证，梳理网络边界。",
        "安全区域边界": "配置边界防火墙/ACL，加强入侵防范与恶意代码检测，完善边界安全审计。",
        "安全计算环境": "加强身份鉴别与访问控制，关闭不必要端口与服务，及时安装安全补丁，启用审计日志与备份恢复。",
        "安全管理中心": "部署集中管控平台，规范系统/审计/安全管理员三权分立，统一日志审计。",
        "安全管理制度": "建立并发布安全策略与管理制度，明确制度评审、修订与发布流程。",
        "安全管理机构": "设置专门安全岗位与职责分工，建立安全决策与审批机制。",
        "安全管理人员": "落实人员录用/离岗/培训/考核管理，签订保密协议，规范外部人员管理。",
        "安全建设管理": "按照定级要求开展方案设计与产品选型，完善项目验收与交付管理。",
        "安全运维管理": "建立资产台账与账号管理制度，规范变更流程，落实备份与应急响应预案。",
    }
    advice = base.get(cat, "对照 GB/T 22239-2019 相应条款逐项整改，补齐制度、记录与配置。")
    if risk == "高":
        advice = f"【高风险项】{advice} 该项风险较高，应作为最高优先级限期整改并复查。"
    elif risk == "中":
        advice = f"【中风险项】{advice} 建议近期安排整改并跟踪验证。"
    if control.check_method:
        advice += f" 建议按检查方法执行：{control.check_method}"
    return advice


BASELINE_ENGINES = {
    "linux_baseline", "mysql_baseline", "redis_baseline",
    "ssh_baseline", "windows_baseline",
}


def _collect_task_vulns(db: Session, scan_task_id, severity_filter=None,
                        scanner_filter=None):
    """按扫描任务聚合漏洞：可选按等级/引擎过滤。"""
    task = db.query(ScanTask).filter(ScanTask.id == scan_task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    vulns = []
    assets = []
    asset_ids = set()
    results = db.query(ScanResult).filter(ScanResult.scan_task_id == task.id).all()
    for r in results:
        if r.asset_id:
            asset_ids.add(r.asset_id)
    for aid in asset_ids:
        a = db.query(Asset).filter(Asset.id == aid).first()
        if a:
            assets.append(a)
    query = db.query(Vulnerability).filter(Vulnerability.asset_id.in_(asset_ids)) \
        if asset_ids else db.query(Vulnerability).filter(Vulnerability.id == 0)
    if severity_filter:
        query = query.filter(Vulnerability.severity.in_(severity_filter))
    if scanner_filter:
        query = query.filter(Vulnerability.scanner.in_(scanner_filter))
    for v in query.all():
        a = next((x for x in assets if x.id == v.asset_id), None)
        v._asset_name = a.name if a else None
        v._asset_ip = a.ip_address if a else None
        vulns.append(v)
    return task, assets, vulns


def _high_risk_report(db: Session, scan_task_id):
    """高危漏洞报告：仅统计严重/高危漏洞。"""
    task, assets, vulns = _collect_task_vulns(
        db, scan_task_id, severity_filter=["critical", "high"])
    severity_counts = {}
    for v in vulns:
        severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1
    template = _env.get_template("high_risk_report.html")
    return template.render(
        task=task, assets=assets, vulns=vulns,
        severity_label=SEVERITY_LABEL, severity_color=SEVERITY_COLOR,
        severity_counts=severity_counts,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def _baseline_report(db: Session, scan_task_id):
    """系统基线检查报告：聚合基线引擎发现项。"""
    task, assets, vulns = _collect_task_vulns(
        db, scan_task_id, scanner_filter=BASELINE_ENGINES)
    # 按引擎统计
    engine_counts = {}
    for v in vulns:
        engine = v.scanner or "unknown"
        engine_counts[engine] = engine_counts.get(engine, 0) + 1
    template = _env.get_template("baseline_report.html")
    return template.render(
        task=task, assets=assets, vulns=vulns,
        severity_label=SEVERITY_LABEL, engine_counts=engine_counts,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def _gap_report(db: Session, project_id):
    """等保差距分析报告：分类符合率 + 不符合项整改建议。"""
    project = db.query(ComplianceProject).filter(ComplianceProject.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="测评项目不存在")
    controls = db.query(ComplianceControl).filter(
        ComplianceControl.project_id == project.id
    ).order_by(ComplianceControl.control_code).all()
    categories = {}
    for c in controls:
        cat = categories.setdefault(c.category, {"total": 0, "符合": 0, "部分符合": 0,
                                                  "不符合": 0, "未检查": 0, "不适用": 0})
        cat["total"] += 1
        cat[c.status] = cat.get(c.status, 0) + 1
    for cat in categories.values():
        evaluated = cat["total"] - cat["未检查"] - cat["不适用"]
        cat["rate"] = round((cat["符合"] + cat["部分符合"]) / evaluated * 100, 1) \
            if evaluated else 0
    noncompliant = [c for c in controls if c.status in ("不符合", "部分符合")]
    for c in noncompliant:
        c.remediation_advice = _remediation_advice(c)
    template = _env.get_template("gap_report.html")
    return template.render(
        project=project, controls=controls, categories=categories,
        noncompliant=noncompliant,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )
