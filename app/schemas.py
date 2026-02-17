# schemas.py
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


# ==================== INCIDENT SCHEMAS ====================

class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    service: str = Field(..., min_length=1, max_length=200)
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    description: Optional[str] = None
    incident_metadata: Optional[Dict[str, Any]] = {}


class IncidentResponse(BaseModel):
    id: int
    title: str
    service: str
    severity: str
    status: str
    description: Optional[str]
    incident_metadata: Dict[str, Any]
    logs_analyzed: int
    root_cause: Optional[str]
    impact_analysis: Optional[str]
    ai_confidence: float
    recommended_fix: Optional[str]
    actual_fix: Optional[str]
    fix_applied: bool
    detected_at: datetime
    resolved_at: Optional[datetime]
    created_at: datetime
    updated_at: Optional[datetime]
    mttr_minutes: Optional[float]

    class Config:
        from_attributes = True


# ==================== ANALYSIS SCHEMAS ====================

class AnalysisStep(BaseModel):
    step: str
    details: str
    confidence: float


class AnalysisResponse(BaseModel):
    incident_id: int
    root_cause: str
    impact: str
    recommended_fix: str
    confidence: float
    estimated_time: str
    risk_level: str
    steps: List[AnalysisStep]
    similar_incidents: List[int]


# ==================== APPROVAL SCHEMAS ====================

class ApprovalRequestResponse(BaseModel):
    id: int
    incident_id: int
    action: str
    details: Optional[str]
    risk_level: str
    estimated_time: Optional[str]
    confidence: float
    status: str
    approved_by: Optional[str]
    decision_comment: Optional[str]
    decided_at: Optional[datetime]
    executed: bool
    execution_result: Optional[Dict[str, Any]]
    created_at: datetime

    class Config:
        from_attributes = True


class ApprovalDecision(BaseModel):
    approved: bool
    comment: Optional[str] = None
    approved_by: str = "system"


# ==================== METRICS SCHEMAS ====================

class SystemMetricsResponse(BaseModel):
    mttr: str
    mttr_reduction: str
    auto_diagnosed: str
    repeated_incidents: str
    confidence_accuracy: str
    human_override: str
    uptime: str
    total_incidents: int
    incidents_today: int


class LearningMetricResponse(BaseModel):
    metric_name: str
    accuracy: float
    total_samples: int
    correct_predictions: int

    class Config:
        from_attributes = True


# ==================== LOG SCHEMAS ====================

class LogEntry(BaseModel):
    timestamp: datetime
    level: str
    service: str
    message: str
    metadata: Optional[Dict[str, Any]] = {}


class MetricData(BaseModel):
    timestamp: datetime
    metric_name: str
    value: float
    unit: str


# ==================== SIMILAR INCIDENT SCHEMAS ====================

class SimilarIncident(BaseModel):
    incident_id: int
    title: str
    similarity_score: float
    resolution: Optional[str]
    success: bool