from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..models.asset import Asset
from ..models.compliance import ComplianceControl, ComplianceProject
from ..models.scan import ScanResult, ScanTask
from ..models.vulnerability import Vulnerability


def dashboard_stats(db: Session):
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).all()
    tasks = db.query(ScanTask).all()
    projects = db.query(ComplianceProject).all()

    severity_counts = dict(Counter(v.severity or "info" for v in vulns))
    status_counts = dict(Counter(v.status or "open" for v in vulns))
    task_status_counts = dict(Counter(t.status or "pending" for t in tasks))

    # 近 30 天漏洞发现趋势
    today = datetime.now()
    trend = []
    for i in range(29, -1, -1):
        day = today - timedelta(days=i)
        count = sum(1 for v in vulns if v.first_seen and v.first_seen.date() == day.date())
        trend.append({"date": day.strftime("%m-%d"), "count": count})

    # 等保检查项符合率
    controls = db.query(ComplianceControl).all()
    compliance = {
        "total": len(controls),
        "符合": 0, "部分符合": 0, "不符合": 0, "未检查": 0, "不适用": 0,
    }
    for c in controls:
        compliance[c.status] = compliance.get(c.status, 0) + 1
    evaluated = compliance["total"] - compliance["未检查"] - compliance["不适用"]
    compliance["compliance_rate"] = round(
        (compliance["符合"] + compliance["部分符合"]) / evaluated * 100, 1
    ) if evaluated else 0

    # 资产类型分布
    asset_type_counts = dict(Counter(a.asset_type for a in assets))

    # 最近扫描任务
    recent_tasks = db.query(ScanTask).order_by(ScanTask.id.desc()).limit(10).all()

    return {
        "asset_total": len(assets),
        "asset_online": sum(1 for a in assets if a.status == "online"),
        "vuln_total": len(vulns),
        "vuln_severity": severity_counts,
        "vuln_status": status_counts,
        "vuln_trend_30d": trend,
        "high_critical": severity_counts.get("high", 0) + severity_counts.get("critical", 0),
        "task_total": len(tasks),
        "task_status": task_status_counts,
        "remediation_rate": _remediation_rate(db),
        "compliance": compliance,
        "asset_types": asset_type_counts,
        "recent_tasks": [{"id": t.id, "name": t.name, "status": t.status,
                          "progress": t.progress} for t in recent_tasks],
    }


def _remediation_rate(db: Session):
    vulns = db.query(Vulnerability).all()
    if not vulns:
        return 0
    closed = sum(1 for v in vulns if v.status in ("fixed", "closed"))
    return round(closed / len(vulns) * 100, 1)
