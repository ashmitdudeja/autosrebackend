# app/main.py
"""
ENHANCED: CloudWatch Log Monitoring + LLM Analysis + Feedback Learning
Logs are now auto-monitored from CloudWatch — no manual pasting required.
"""
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from contextlib import asynccontextmanager
from typing import List, Optional
import uvicorn
import os
import logging

from app.database import engine, get_db, Base
from app.models import Incident, ApprovalRequest, SystemMetric, LearningMetric
from app.schemas import (
    IncidentCreate, IncidentResponse, AnalysisResponse,
    ApprovalRequestResponse, ApprovalDecision, SystemMetricsResponse
)
from app.services import IncidentService, MetricsService
from app.ai_agent import AIAgentService
from app.llm_service import llm_service
from app.feedback_learning import feedback_service
from app.cloudwatch_monitor import cloudwatch_monitor
from app.monitor_config import monitor_config

# Setup logger
logger = logging.getLogger(__name__)

# Create tables
Base.metadata.create_all(bind=engine)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    print("🚀 AutoSRE Backend Starting...")
    print("📊 Database initialized")
    print("🤖 AI Agent ready")
    print("🧠 Feedback Learning System - ENABLED")
    if llm_service.enabled:
        print(f"🧠 OpenAI {llm_service.model} - ENABLED")
    else:
        print("⚠️  OpenAI LLM - DISABLED (no API key)")

    # Start CloudWatch monitor if configured
    if monitor_config.ready:
        await cloudwatch_monitor.start()
        print(f"☁️  CloudWatch Monitor - STARTED ({len(monitor_config.log_groups)} log groups)")
    else:
        reasons = []
        if not monitor_config.enabled:
            reasons.append("disabled")
        if not monitor_config.aws_configured:
            reasons.append("no AWS creds")
        if not monitor_config.log_groups:
            reasons.append("no log groups")
        print(f"⚠️  CloudWatch Monitor - NOT STARTED ({', '.join(reasons)})")

    yield

    # Shutdown
    await cloudwatch_monitor.stop()
    print("👋 AutoSRE Backend Shutting Down...")

app = FastAPI(
    title="AutoSRE API",
    description="AI-Powered Incident Resolution with CloudWatch Monitoring & Feedback Learning",
    version="3.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize services
incident_service = IncidentService()
ai_service = AIAgentService  # LangGraph agent
metrics_service = MetricsService()


@app.get("/")
async def root():
    return {
        "message": "AutoSRE API v3.0 - CloudWatch Monitoring + AI Incident Analysis",
        "version": "3.0.0",
        "status": "operational",
        "llm_enabled": llm_service.enabled,
        "llm_model": llm_service.model if llm_service.enabled else "disabled",
        "feedback_learning_enabled": feedback_service.learning_enabled,
        "cloudwatch_monitor": cloudwatch_monitor.is_running,
        "features": [
            "CloudWatch Log Monitoring (auto-detect errors)",
            "OpenAI GPT-4 powered root cause analysis",
            "Intelligent fix recommendations",
            "Human feedback learning system",
            "Re-investigation on rejection with learned constraints",
            "AI-powered incident analysis"
        ],
        "docs": "/docs"
    }


@app.get("/health")
async def health_check():
    """Health check with CloudWatch monitor, LLM, and feedback learning status"""
    return {
        "status": "healthy",
        "service": "autosre-backend",
        "llm_enabled": llm_service.enabled,
        "llm_model": llm_service.model if llm_service.enabled else "disabled",
        "feedback_learning_enabled": feedback_service.learning_enabled,
        "cloudwatch_monitor_running": cloudwatch_monitor.is_running
    }


# ==================== LLM STATUS ENDPOINTS ====================

@app.get("/api/llm/status")
async def llm_status():
    """
    Get OpenAI LLM service status and configuration
    """
    return {
        "provider": "openai",
        "enabled": llm_service.enabled,
        "model": llm_service.model if llm_service.enabled else "not configured",
        "api_key_configured": bool(llm_service.openai_key),
        "info": {
            "message": "OpenAI GPT-4 is active" if llm_service.enabled else "OpenAI API key not configured",
            "setup": "Add OPENAI_API_KEY to .env file" if not llm_service.enabled else "Ready to use",
            "get_key": "https://platform.openai.com/api-keys"
        }
    }


@app.post("/api/llm/test")
async def test_llm():
    """
    Test OpenAI connectivity with a simple prompt
    """
    if not llm_service.enabled:
        return {
            "success": False,
            "provider": "openai",
            "error": "OpenAI API key not configured",
            "message": "Please add OPENAI_API_KEY to your .env file",
            "get_key": "https://platform.openai.com/api-keys"
        }
    
    try:
        # Create a simple test prompt
        test_incident = {
            "id": 0,
            "title": "Test incident",
            "service": "test-service",
            "severity": "low"
        }
        
        test_log_analysis = {
            "summary": "Test log analysis",
            "error_rate": 0,
            "confidence": 1.0
        }
        
        test_metrics_analysis = {
            "summary": "Test metrics analysis",
            "confidence": 1.0
        }
        
        # Test root cause analysis
        result = await llm_service.analyze_root_cause(
            test_incident,
            test_log_analysis,
            test_metrics_analysis,
            []
        )
        
        return {
            "success": True,
            "provider": "openai",
            "model": llm_service.model,
            "test_result": result[:200] + "..." if len(result) > 200 else result,
            "message": "OpenAI GPT-4 is working correctly!"
        }
        
    except Exception as e:
        return {
            "success": False,
            "provider": "openai",
            "error": str(e),
            "message": "OpenAI API test failed. Check your API key and account status.",
            "troubleshooting": {
                "check_key": "Verify OPENAI_API_KEY in .env file",
                "check_billing": "https://platform.openai.com/account/billing",
                "check_usage": "https://platform.openai.com/usage"
            }
        }


# ==================== INCIDENT ENDPOINTS ====================

@app.post("/api/incidents", response_model=IncidentResponse)
async def create_incident(
    incident: IncidentCreate,
    db: Session = Depends(get_db)
):
    """
    Create a new incident
    FIX 2: Deduplication handled in service layer
    """
    return incident_service.create_incident(db, incident)


@app.get("/api/incidents", response_model=List[IncidentResponse])
async def get_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    """Get all incidents with optional filtering"""
    return incident_service.get_incidents(db, status, severity, limit)


@app.get("/api/incidents/{incident_id}", response_model=IncidentResponse)
async def get_incident(incident_id: int, db: Session = Depends(get_db)):
    """Get a specific incident by ID"""
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@app.post("/api/incidents/{incident_id}/analyze", response_model=AnalysisResponse)
async def analyze_incident(
    incident_id: int,
    db: Session = Depends(get_db)
):
    """
    Trigger AI analysis for an incident
    Uses LLM for intelligent root cause analysis
    """
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Fetch raw logs from incident metadata if available
    raw_logs = None
    if incident.incident_metadata:
        raw_logs = incident.incident_metadata.get("raw_logs")

    analysis = await ai_service.analyze_incident(
        db,
        incident,
        raw_logs=raw_logs
    )

    return analysis


@app.put("/api/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: int,
    status: str,
    db: Session = Depends(get_db)
):
    """Update incident status"""
    incident = incident_service.update_incident_status(db, incident_id, status)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"success": True, "incident": incident}


# ==================== APPROVAL ENDPOINTS WITH FEEDBACK LEARNING ====================

@app.get("/api/approvals", response_model=List[ApprovalRequestResponse])
async def get_approval_queue(
    status: str = "pending",
    db: Session = Depends(get_db)
):
    """Get pending approval requests"""
    return incident_service.get_approval_requests(db, status)


@app.post("/api/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: int,
    decision: ApprovalDecision,
    db: Session = Depends(get_db)
):
    """
    Approve or reject a suggested fix
    
    🎯 BEHAVIOR:
    - APPROVED: Human implements fix manually in their own systems
    - REJECTED: Triggers re-investigation with learned constraints
    
    ⚠️  NO AUTO-EXECUTION: AutoSRE provides intelligent recommendations only
    """
    try:
        # Update approval status
        approval = incident_service.decide_approval(
            db, approval_id, decision.approved, decision.comment
        )
        
        if not approval:
            raise HTTPException(status_code=404, detail="Approval request not found")
        
        # === HUMAN APPROVED ===
        if decision.approved:
            logger.info(f"✅ Approval #{approval_id} APPROVED by human")
            
            # 🧠 LEARN FROM APPROVAL (positive reinforcement)
            learning_result = await feedback_service.process_approval(
                db=db,
                approval=approval
            )
            
            return {
                "success": True,
                "approved": True,
                "approval": approval,
                "learning": learning_result,
                "message": "✅ Recommendation approved! Please implement manually in your systems.",
                "warning": "⚠️  AutoSRE does NOT execute fixes - you must implement this manually"
            }
        
        # === HUMAN REJECTED ===
        else:
            logger.warning(f"🚫 Approval #{approval_id} REJECTED - triggering re-investigation")
            
            # 🧠 LEARN FROM REJECTION & PREPARE RE-INVESTIGATION
            learning_result = await feedback_service.process_rejection(
                db=db,
                approval=approval,
                rejection_comment=decision.comment
            )
            
            return {
                "success": True,
                "approved": False,
                "approval": approval,
                "learning": learning_result,
                "message": "🔄 Incident returned for re-investigation with learned constraints"
            }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Approval decision failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ==================== FEEDBACK LEARNING ENDPOINTS ====================

@app.get("/api/learning/summary")
async def get_learning_summary(
    service: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Get a summary of what the AI has learned from human feedback
    """
    try:
        # Get learning metrics
        metrics = metrics_service.get_learning_metrics(db)
        
        if service:
            metrics = [m for m in metrics if service.lower() in m.metric_name.lower()]
        
        return {
            "total_metrics": len(metrics),
            "metrics": [
                {
                    "name": m.metric_name,
                    "accuracy": f"{m.accuracy:.1f}%",
                    "samples": m.total_samples,
                    "correct": m.correct_predictions
                }
                for m in metrics
            ],
            "learning_enabled": feedback_service.learning_enabled
        }
        
    except Exception as e:
        logger.error(f"Failed to get learning summary: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/incidents/{incident_id}/feedback-history")
async def get_incident_feedback_history(
    incident_id: int,
    db: Session = Depends(get_db)
):
    """
    Get the feedback/learning history for a specific incident
    """
    try:
        incident = incident_service.get_incident(db, incident_id)
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        
        metadata = incident.incident_metadata or {}
        
        return {
            "incident_id": incident_id,
            "rejection_history": metadata.get("rejection_history", []),
            "approved_recommendation": metadata.get("approved_recommendation"),
            "re_investigation": metadata.get("re_investigation"),
            "status": incident.status
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get feedback history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ==================== METRICS ENDPOINTS ====================

@app.get("/api/metrics", response_model=SystemMetricsResponse)
async def get_system_metrics(
    time_range: str = "24h",
    db: Session = Depends(get_db)
):
    """Get system-wide metrics"""
    return metrics_service.calculate_system_metrics(db, time_range)


@app.get("/api/metrics/learning")
async def get_learning_metrics(db: Session = Depends(get_db)):
    """Get AI learning metrics"""
    return metrics_service.get_learning_metrics(db)


@app.get("/api/metrics/incidents/trend")
async def get_incident_trends(
    days: int = 30,
    db: Session = Depends(get_db)
):
    """Get incident trends over time"""
    return metrics_service.get_incident_trends(db, days)


# ==================== SIMILAR INCIDENTS ====================

@app.get("/api/incidents/{incident_id}/similar")
async def get_similar_incidents(
    incident_id: int,
    limit: int = 5,
    db: Session = Depends(get_db)
):
    """Find similar past incidents using vector search"""
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    similar = await ai_service.find_similar_incidents(db, incident, limit)
    return {"incident_id": incident_id, "similar_incidents": similar}


# ==================== LOGS & DIAGNOSTICS ====================

@app.get("/api/incidents/{incident_id}/logs")
async def get_incident_logs(
    incident_id: int,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get logs related to an incident"""
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    logs = await ai_service.fetch_logs(incident)
    return {"incident_id": incident_id, "logs": logs, "count": len(logs)}


@app.get("/api/incidents/{incident_id}/metrics")
async def get_incident_metrics(
    incident_id: int,
    db: Session = Depends(get_db)
):
    """Get metrics data for an incident"""
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    metrics = await ai_service.fetch_metrics(incident)
    return {"incident_id": incident_id, "metrics": metrics}


# ==================== WEBHOOKS ====================

@app.post("/api/webhooks/alert")
async def receive_alert(alert_data: dict, db: Session = Depends(get_db)):
    """
    Receive alerts from monitoring systems
    Treats alerts as signals — many alerts map to one incident while it's open
    """
    incident_data = IncidentCreate(
        title=alert_data.get("title", "Unknown Alert"),
        service=alert_data.get("service", "unknown"),
        severity=alert_data.get("severity", "medium"),
        description=alert_data.get("description", ""),
        incident_metadata=alert_data
    )

    incident = incident_service.create_incident(db, incident_data)

    if incident.severity in ["high", "critical"] and incident.status == "investigating":
        try:
            await ai_service.analyze_incident(db, incident)
        except HTTPException as e:
            print(f"[Webhook] Incident #{incident.id} already analyzed: {e.detail}")

    return {"success": True, "incident_id": incident.id, "service": incident.service}


# ==================== CLOUDWATCH MONITOR ENDPOINTS ====================

@app.get("/api/cloudwatch/status")
async def cloudwatch_status():
    """Get CloudWatch monitor status, config, and stats"""
    return cloudwatch_monitor.get_status()


@app.post("/api/cloudwatch/start")
async def cloudwatch_start():
    """Start the CloudWatch log monitor"""
    if cloudwatch_monitor.is_running:
        return {"success": False, "message": "Monitor is already running"}

    if not monitor_config.aws_configured:
        raise HTTPException(
            status_code=400,
            detail="AWS credentials not configured. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY."
        )
    if not monitor_config.log_groups:
        raise HTTPException(
            status_code=400,
            detail="No log groups configured. Set CLOUDWATCH_LOG_GROUPS env var."
        )

    monitor_config.enabled = True
    await cloudwatch_monitor.start()
    return {"success": True, "message": "CloudWatch monitor started", "status": cloudwatch_monitor.get_status()}


@app.post("/api/cloudwatch/stop")
async def cloudwatch_stop():
    """Stop the CloudWatch log monitor"""
    if not cloudwatch_monitor.is_running:
        return {"success": False, "message": "Monitor is not running"}

    await cloudwatch_monitor.stop()
    return {"success": True, "message": "CloudWatch monitor stopped"}


@app.post("/api/cloudwatch/poll-now")
async def cloudwatch_poll_now():
    """
    Trigger an immediate poll of all configured log groups.
    Useful for testing without waiting for the next poll interval.
    """
    if not monitor_config.aws_configured:
        raise HTTPException(
            status_code=400,
            detail="AWS credentials not configured"
        )
    if not monitor_config.log_groups:
        raise HTTPException(
            status_code=400,
            detail="No log groups configured"
        )

    results = await cloudwatch_monitor.poll_now()
    return {"success": True, "results": results}


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
