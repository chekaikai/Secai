from fastapi import APIRouter, Depends, File, Form, UploadFile
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...core.utils import model_to_dict
from ...models.user import User
from ...schemas import ComplianceProjectCreate, ComplianceProjectUpdate, ControlUpdate
from ...security.rbac import require_perm
from ...services.ai_client import call_ai
from ...services.compliance_service import (
    auto_check_control,
    create_project,
    delete_control,
    delete_project,
    gap_analysis,
    get_project,
    list_controls,
    list_projects,
    update_control,
    upload_evidence,
)
from ...services.rag_service import retrieve_knowledge
from ..deps import get_current_user

router = APIRouter(prefix="/compliance", tags=["等保测评"])


@router.get("/templates")
def list_templates_api(db: Session = Depends(get_db)):
    from ...models.compliance import ComplianceTemplate
    templates = db.query(ComplianceTemplate).order_by(ComplianceTemplate.id).all()
    return [model_to_dict(t) for t in templates]


@router.get("/projects")
def list_projects_api(
    page: int = 1,
    page_size: int = 20,
    keyword: str = None,
    category: str = None,
    db: Session = Depends(get_db),
):
    items, total = list_projects(db, page, page_size, keyword, category)
    return {"items": [model_to_dict(p) for p in items], "total": total}


@router.post("/projects")
def create_project_api(
    data: ComplianceProjectCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("compliance:create")),
):
    return model_to_dict(create_project(db, data, user))


@router.get("/projects/{project_id}")
def get_project_api(project_id: int, db: Session = Depends(get_db)):
    project = get_project(db, project_id)
    from ...core.utils import load_json
    data = model_to_dict(project)
    data["target_assets"] = load_json(project.target_assets)
    return data


@router.delete("/projects/{project_id}")
def delete_project_api(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("compliance:create")),
):
    return delete_project(db, project_id, user)


@router.get("/projects/{project_id}/controls")
def controls_api(
    project_id: int,
    category: str = None,
    status: str = None,
    db: Session = Depends(get_db),
):
    project, controls = list_controls(db, project_id, category, status)
    return {
        "project": model_to_dict(project),
        "categories": sorted({c.category for c in controls}),
        "items": [model_to_dict(c) for c in controls],
    }


@router.put("/controls/{control_id}")
def evaluate_api(
    control_id: int,
    data: ControlUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("compliance:evaluate")),
):
    control = update_control(db, control_id, data, user)
    return model_to_dict(control)


@router.post("/controls/{control_id}/auto-check")
def auto_check_api(
    control_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("compliance:evaluate")),
):
    control = auto_check_control(db, control_id)
    return model_to_dict(control)


@router.delete("/controls/{control_id}")
def delete_control_api(
    control_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("compliance:evaluate")),
):
    return delete_control(db, control_id, user)


@router.post("/evidence")
def upload_evidence_api(
    project_id: int = Form(...),
    control_id: int = Form(...),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("compliance:evidence")),
):
    evidence = upload_evidence(db, project_id, control_id, file, user)
    return model_to_dict(evidence)


@router.get("/projects/{project_id}/gap-analysis")
def gap_api(project_id: int, db: Session = Depends(get_db)):
    project, stats, noncompliant = gap_analysis(db, project_id)
    return {
        "project": model_to_dict(project),
        "stats": stats,
        "noncompliant": [model_to_dict(c) for c in noncompliant],
    }


@router.post("/projects/{project_id}/analyze")
def analyze_api(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    """AI 等保差距分析。"""
    project, stats, noncompliant = gap_analysis(db, project_id)
    input_data = {
        "project_name": project.name,
        "level": project.level,
        "overall_score": project.overall_score,
        "progress": project.progress,
        "category_stats": stats,
        "noncompliant_controls": [
            {"code": c.control_code, "name": c.control_name, "status": c.status}
            for c in noncompliant[:30]
        ],
    }
    evidence = retrieve_knowledge(db, "等级保护 差距分析 整改")
    result = call_ai(db, "compliance", {
        "input": input_data, "evidence": evidence,
        "prompt": f"分析测评项目 {project.name} 的差距",
    }, target_type="compliance_project", target_id=project.id)
    return result
