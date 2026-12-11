from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from ..core.database import Base


class AiModel(Base):
    __tablename__ = "ai_model"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    model_type = Column(String(50), default="openai_compatible")  # openai_compatible / ollama
    base_url = Column(String(500))
    api_key = Column(String(500))
    model_name = Column(String(200))
    enabled = Column(Boolean, default=False)
    is_default = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class AiAnalysis(Base):
    __tablename__ = "ai_analysis"

    id = Column(Integer, primary_key=True)
    analysis_type = Column(String(50))  # vulnerability / baseline / compliance / report / chat
    target_type = Column(String(50))
    target_id = Column(Integer)
    input_data = Column(Text)  # 输入留档
    prompt = Column(Text)
    output = Column(Text)
    evidence_sources = Column(Text)  # RAG 依据
    model_name = Column(String(200))
    model_type = Column(String(50))
    cost = Column(Float, default=0)
    status = Column(String(20), default="success")
    created_at = Column(DateTime, default=datetime.now)


class KnowledgeDocument(Base):
    __tablename__ = "knowledge_document"

    id = Column(Integer, primary_key=True)
    title = Column(String(300), nullable=False)
    category = Column(String(100))
    content = Column(Text)
    keywords = Column(String(500))
    source = Column(String(200))
    created_at = Column(DateTime, default=datetime.now)
