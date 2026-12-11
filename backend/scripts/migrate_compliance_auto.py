"""迁移：Linux 测评检查项启用自动检测，并清理旧的无效自动检查结果。"""

import json
import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (_REPO_ROOT, os.path.join(_REPO_ROOT, "compliance")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sqlalchemy import text

from backend.app.core.database import SessionLocal, engine

# 可技术验证、改为自动检查的 Linux 检查项
AUTO_CODES = ["L.1.2.3", "L.1.4.4", "L.1.4.5", "L.1.6.1", "L.1.7.1", "L.1.7.2"]
OLD_RESULT = "自动检查未发现明确不符合项，建议人工复核"
UNKNOWN_DETAIL = "未读取到该配置项（可能未配置或当前账号无读取权限），无法自动判定是否符合"


def enrich_auto_results():
    """为已有自动检查结果补充「无法判定」说明与整改建议，并刷新结果说明。"""
    from backend.app.models.compliance import ComplianceControl
    from scanner.plugins.host.linux_compliance import RULES, _summary_text, normalize_code

    db = SessionLocal()
    updated = 0
    try:
        rows = db.query(ComplianceControl).filter(
            ComplianceControl.auto_result.isnot(None)).all()
        for control in rows:
            rules = RULES.get(normalize_code(control.control_code))
            if not rules:
                continue
            try:
                data = json.loads(control.auto_result)
            except (TypeError, ValueError):
                continue
            name_map = {r["name"]: r for r in rules}
            changed = False
            for asset in data.get("assets") or []:
                for sub in asset.get("sub_checks") or []:
                    rule = name_map.get(sub.get("name"))
                    if not rule:
                        continue
                    if sub.get("status") == "无法判定":
                        detail = UNKNOWN_DETAIL
                        suggestion = "请人工登录主机核查；若确认未配置，建议：" + rule["suggestion"]
                    elif sub.get("status") == "不符合":
                        detail = sub.get("detail") or ""
                        suggestion = sub.get("suggestion") or rule["suggestion"]
                    else:
                        detail = sub.get("detail") or ""
                        suggestion = ""
                    if sub.get("detail") != detail or sub.get("suggestion") != suggestion:
                        sub["detail"] = detail
                        sub["suggestion"] = suggestion
                        changed = True
            if changed:
                data["summary"] = _summary_text(data.get("assets") or [])
                control.result_detail = data["summary"]
                control.auto_result = json.dumps(data, ensure_ascii=False)
                updated += 1
        db.commit()
    finally:
        db.close()
    print(f"已补充/刷新自动检查明细：{updated} 条")



def main():
    with engine.connect() as conn:
        codes = "', '".join(AUTO_CODES)
        result = conn.execute(text(
            f"UPDATE compliance_control SET check_type='auto', evidence_required=false "
            f"WHERE category LIKE '%Linux%' AND control_code IN ('{codes}')"))
        print(f"已改为自动检查的检查项：{result.rowcount} 条")

        reset = conn.execute(text(
            "UPDATE compliance_control SET status='未检查', result_detail=NULL, auto_result=NULL "
            "WHERE category LIKE '%Linux%' AND auto_result IS NULL AND result_detail = :old"),
            {"old": OLD_RESULT})
        print(f"已清理旧的无效自动检查结果：{reset.rowcount} 条")

        projects = [r[0] for r in conn.execute(text(
            "SELECT DISTINCT project_id FROM compliance_control "
            "WHERE project_id IS NOT NULL AND category LIKE '%Linux%'"))]
        conn.commit()

    if projects:
        from backend.app.models.compliance import ComplianceProject
        from backend.app.services.compliance_service import recalc_progress

        db = SessionLocal()
        try:
            for pid in projects:
                project = db.query(ComplianceProject).filter(ComplianceProject.id == pid).first()
                if project:
                    recalc_progress(db, project)
                    print(f"已重算项目 {project.name} 的进度与得分")
        finally:
            db.close()

    enrich_auto_results()
    print("迁移完成")


if __name__ == "__main__":
    main()
