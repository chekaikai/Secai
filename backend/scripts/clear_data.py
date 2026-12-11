"""清理测试/业务数据脚本：删除扫描、漏洞、资产、等保项目、报告、AI 分析、审计日志等业务数据。

保留基础配置：用户/角色/权限、扫描引擎、扫描策略、等保模板与模板控制项、AI 模型、知识库文档。

用法：
    /opt/anaconda3/envs/secai/bin/python backend/scripts/clear_data.py          # 预览将删除的数据
    /opt/anaconda3/envs/secai/bin/python backend/scripts/clear_data.py --yes    # 确认删除
"""

import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (_REPO_ROOT, os.path.join(_REPO_ROOT, "compliance")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from backend.app.core.database import SessionLocal
from backend.app.models.ai import AiAnalysis
from backend.app.models.asset import Asset, AssetGroup, AssetService
from backend.app.models.compliance import (
    ComplianceControl,
    ComplianceEvidence,
    ComplianceProject,
    ComplianceResult,
)
from backend.app.models.scan import ScanResult, ScanTask
from backend.app.models.system import AuditLog, Report
from backend.app.models.user import User
from backend.app.models.vulnerability import RemediationTask, Vulnerability, VulnerabilityHistory


def main(confirm=False):
    db = SessionLocal()
    try:
        counts = {
            "审计日志": db.query(AuditLog).count(),
            "报告": db.query(Report).count(),
            "AI 分析记录": db.query(AiAnalysis).count(),
            "整改任务": db.query(RemediationTask).count(),
            "漏洞变更历史": db.query(VulnerabilityHistory).count(),
            "漏洞": db.query(Vulnerability).count(),
            "扫描结果": db.query(ScanResult).count(),
            "扫描任务": db.query(ScanTask).count(),
            "资产服务": db.query(AssetService).count(),
            "资产分组": db.query(AssetGroup).count(),
            "资产": db.query(Asset).count(),
            "等保证据": db.query(ComplianceEvidence).count(),
            "等保测评结果": db.query(ComplianceResult).count(),
            "项目控制项": db.query(ComplianceControl).filter(ComplianceControl.project_id != None).count(),
            "等保项目": db.query(ComplianceProject).count(),
        }
        print("将删除以下业务数据（保留用户/角色/权限/引擎/策略/模板/AI 模型/知识库）：")
        for k, v in counts.items():
            print(f"  {k}: {v}")
        if not confirm:
            print("\n预览模式，未删除。加 --yes 执行删除。")
            return

        # 按依赖顺序删除：子表在前
        db.query(AuditLog).delete()
        db.query(Report).delete()
        db.query(AiAnalysis).delete()
        db.query(RemediationTask).delete()
        db.query(VulnerabilityHistory).delete()
        db.query(Vulnerability).delete()
        db.query(ScanResult).delete()
        db.query(ScanTask).delete()
        db.query(AssetService).delete()
        for asset in db.query(Asset).all():
            asset.groups = []
        db.query(AssetGroup).delete()
        db.query(Asset).delete()
        db.query(ComplianceEvidence).delete()
        db.query(ComplianceResult).delete()
        db.query(ComplianceControl).filter(ComplianceControl.project_id != None).delete(synchronize_session=False)
        db.query(ComplianceProject).delete()
        db.commit()
        print("\n业务数据已清理完成。")
    finally:
        db.close()


if __name__ == "__main__":
    main(confirm="--yes" in sys.argv)
