from sqlalchemy.orm import Session

from ..models.ai import KnowledgeDocument


def retrieve_knowledge(db: Session, query: str, limit: int = 5) -> list:
    """MVP 关键词检索：匹配知识库文档标题/关键词/内容，返回文档标题与摘要。"""
    if not query:
        return []
    keywords = [k for k in query.replace("，", " ").replace(",", " ").split() if len(k) > 1]
    if not keywords:
        return []
    docs = db.query(KnowledgeDocument).limit(200).all()
    scored = []
    for doc in docs:
        haystack = f"{doc.title} {doc.keywords or ''} {doc.content or ''}"
        score = sum(1 for k in keywords if k.lower() in haystack.lower())
        if score:
            scored.append((score, doc))
    scored.sort(key=lambda x: -x[0])
    result = []
    for _, doc in scored[:limit]:
        result.append({
            "title": doc.title,
            "category": doc.category,
            "content": (doc.content or "")[:500],
            "source": doc.source,
        })
    return result
