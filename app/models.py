# app/models.py - CORRECTED VERSION
from sqlalchemy import Column, Integer, String, DateTime, Float, Boolean, JSON, Text, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.database import Base


class Incident(Base):
    __tablename__ = "incidents"
    
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    service = Column(String(200), nullable=False, index=True)
    severity = Column(String(50), nullable=False, index=True)  # critical, high, medium, low
    status = Column(String(50), default="investigating", index=True)  # investigating, fixing, monitoring, resolved
    description = Column(Text)
    
    # Extra data (renamed from 'metadata' - reserved by SQLAlchemy)
    incident_metadata = Column(JSON, default={})
    logs_analyzed = Column(Integer, default=0)
    
    # AI Analysis
    root_cause = Column(Text)
    impact_analysis = Column(Text)
    ai_confidence = Column(Float, default=0.0)
    
    # Resolution
    recommended_fix = Column(Text)
    actual_fix = Column(Text)
    fix_applied = Column(Boolean, default=False)
    
    # Timestamps
    detected_at = Column(DateTime(timezone=True), server_default=func.now())
    resolved_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Metrics
    mttr_minutes = Column(Float)  # Mean Time To Resolve
    
    # Relationships
    approvals = relationship("ApprovalRequest", back_populates="incident")
    analysis_logs = relationship("AnalysisLog", back_populates="incident")
    
    def __repr__(self):
        return f"<Incident {self.id}: {self.title}>"


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    
    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    
    # Action details
    action = Column(String(500), nullable=False)
    details = Column(Text)
    risk_level = Column(String(50), default="low")  # low, medium, high
    estimated_time = Column(String(50))
    confidence = Column(Float, default=0.0)
    
    # Approval
    status = Column(String(50), default="pending", index=True)  # pending, approved, rejected
    approved_by = Column(String(200))
    decision_comment = Column(Text)
    decided_at = Column(DateTime(timezone=True))
    
    # Execution
    executed = Column(Boolean, default=False)
    execution_result = Column(JSON)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Relationships
    incident = relationship("Incident", back_populates="approvals")
    
    def __repr__(self):
        return f"<ApprovalRequest {self.id}: {self.action}>"


class AnalysisLog(Base):
    __tablename__ = "analysis_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False)
    
    # Analysis steps
    step = Column(String(200))  # log_analysis, metrics_correlation, pattern_matching, etc.
    details = Column(JSON)
    result = Column(Text)
    confidence = Column(Float, default=0.0)
    
    # Agent info
    agent_name = Column(String(100))
    tool_used = Column(String(100))
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    # Relationships
    incident = relationship("Incident", back_populates="analysis_logs")
    
    def __repr__(self):
        return f"<AnalysisLog {self.id}: {self.step}>"


class SystemMetric(Base):
    __tablename__ = "system_metrics"
    
    id = Column(Integer, primary_key=True, index=True)
    
    # Metric type
    metric_type = Column(String(100), nullable=False, index=True)  # mttr, auto_diagnosed, etc.
    value = Column(Float, nullable=False)
    unit = Column(String(50))
    
    # Time period
    time_period = Column(String(50))  # 1h, 24h, 7d, 30d
    
    # Extra data (renamed from 'metadata' - reserved by SQLAlchemy)
    extra_data = Column(JSON, default={})
    
    # Timestamps
    recorded_at = Column(DateTime(timezone=True), server_default=func.now())
    
    def __repr__(self):
        return f"<SystemMetric {self.metric_type}: {self.value}>"


class LearningMetric(Base):
    __tablename__ = "learning_metrics"
    
    id = Column(Integer, primary_key=True, index=True)
    
    # Metric details
    metric_name = Column(String(200), nullable=False)  # pattern_recognition, root_cause_accuracy, etc.
    accuracy = Column(Float, default=0.0)
    
    # Learning data
    total_samples = Column(Integer, default=0)
    correct_predictions = Column(Integer, default=0)
    
    # Context (renamed from 'metadata' - reserved by SQLAlchemy)
    context_data = Column(JSON, default={})
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    def __repr__(self):
        return f"<LearningMetric {self.metric_name}: {self.accuracy}>"


class IncidentEmbedding(Base):
    """Store embeddings for vector search of similar incidents"""
    __tablename__ = "incident_embeddings"
    
    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, unique=True)
    
    # Embedding (stored as JSON array)
    embedding = Column(JSON, nullable=False)
    
    # Model info
    model_name = Column(String(100), default="text-embedding-ada-002")
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    def __repr__(self):
        return f"<IncidentEmbedding for Incident {self.incident_id}>"


class KnowledgeBase(Base):
    """Store learned patterns and solutions"""
    __tablename__ = "knowledge_base"
    
    id = Column(Integer, primary_key=True, index=True)
    
    # Pattern details
    pattern_name = Column(String(300), nullable=False)
    pattern_description = Column(Text)
    
    # Related services
    services = Column(JSON, default=[])  # List of service names
    
    # Solution
    solution = Column(Text)
    success_rate = Column(Float, default=0.0)
    
    # Usage
    times_applied = Column(Integer, default=0)
    times_successful = Column(Integer, default=0)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    def __repr__(self):
        return f"<KnowledgeBase {self.pattern_name}>"