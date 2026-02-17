# app/main.py
"""
ENHANCED: Support for pasted logs with automatic service detection + LLM monitoring + Feedback Learning
"""
from fastapi import FastAPI, HTTPException, Depends, File, UploadFile, Form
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
from app.tools import LogAnalysisTool
from app.llm_service import llm_service  # Import LLM service for health checks
from app.feedback_learning import feedback_service  # Import feedback learning service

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
    print("📋 Log parser ready (CloudTrail, JSON, Text)")
    print("🧠 Feedback Learning System - ENABLED")
    if llm_service.enabled:
        print(f"🧠 OpenAI {llm_service.model} - ENABLED")
    else:
        print("⚠️  OpenAI LLM - DISABLED (no API key)")
    yield
    # Shutdown
    print("👋 AutoSRE Backend Shutting Down...")

app = FastAPI(
    title="AutoSRE API",
    description="AI-Powered Incident Resolution System with LLM Analysis & Feedback Learning",
    version="2.2.0",  # Updated version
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
log_tool = LogAnalysisTool()


@app.get("/")
async def root():
    return {
        "message": "AutoSRE API v2.2 - OpenAI GPT-4 Powered Incident Analysis with Feedback Learning",
        "version": "2.2.0",
        "status": "operational",
        "llm_enabled": llm_service.enabled,
        "llm_model": llm_service.model if llm_service.enabled else "disabled",
        "feedback_learning_enabled": feedback_service.learning_enabled,
        "features": [
            "OpenAI GPT-4 powered root cause analysis",
            "Intelligent fix recommendations",
            "Human feedback learning system",
            "Re-investigation on rejection with learned constraints",
            "Automatic service detection from logs",
            "CloudTrail log support",
            "Multi-format log parsing (JSON, JSONL, Text)",
            "AI-powered incident analysis"
        ],
        "docs": "/docs"
    }


@app.get("/health")
async def health_check():
    """Enhanced health check with OpenAI and feedback learning status"""
    return {
        "status": "healthy",
        "service": "autosre-backend",
        "llm_enabled": llm_service.enabled,
        "llm_model": llm_service.model if llm_service.enabled else "disabled",
        "feedback_learning_enabled": feedback_service.learning_enabled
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


@app.post("/api/incidents/from-logs", response_model=IncidentResponse)
async def create_incident_from_logs(
    title: str = Form(...),
    raw_logs: str = Form(...),
    filename: Optional[str] = Form(None),
    severity: str = Form("high"),
    description: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    """
    NEW: Create incident from pasted logs with automatic service detection
    
    Supports:
    - CloudTrail JSON
    - Generic JSONL
    - Plain text logs
    
    Service is automatically detected from logs!
    """
    try:
        # Parse logs and detect service
        logs, service, confidence, metadata = await log_tool.parse_and_identify(
            raw_logs, filename
        )
        
        print(f"[API] ✓ Detected service: {service} (confidence: {confidence:.0%})")
        
        # Create incident with auto-detected service
        incident_data = IncidentCreate(
            title=title,
            service=service,
            severity=severity,
            description=description or f"Service {service} incident detected from logs (confidence: {confidence:.0%})",
            incident_metadata={
                "auto_detected": True,
                "detection_confidence": confidence,
                "log_count": len(logs),
                "metadata": metadata,
                "filename": filename
            }
        )
        
        incident = incident_service.create_incident(db, incident_data)
        
        return incident
        
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Failed to parse logs: {str(e)}"
        )


@app.post("/api/incidents/from-logs-file", response_model=IncidentResponse)
async def create_incident_from_log_file(
    title: str = Form(...),
    log_file: UploadFile = File(...),
    severity: str = Form("high"),
    description: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    """
    NEW: Create incident from uploaded log file
    
    Supports:
    - .json (CloudTrail, generic JSON)
    - .jsonl (line-by-line JSON)
    - .log, .txt (plain text logs)
    """
    try:
        # Read file content
        content = await log_file.read()
        raw_logs = content.decode('utf-8')
        
        # Parse logs and detect service
        logs, service, confidence, metadata = await log_tool.parse_and_identify(
            raw_logs, log_file.filename
        )
        
        print(f"[API] ✓ Detected service from file '{log_file.filename}': {service} (confidence: {confidence:.0%})")
        
        # Create incident
        incident_data = IncidentCreate(
            title=title,
            service=service,
            severity=severity,
            description=description or f"Service {service} incident from uploaded logs (confidence: {confidence:.0%})",
            incident_metadata={
                "auto_detected": True,
                "detection_confidence": confidence,
                "log_count": len(logs),
                "metadata": metadata,
                "filename": log_file.filename,
                "file_size": len(content)
            }
        )
        
        incident = incident_service.create_incident(db, incident_data)
        
        return incident
        
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Failed to process log file: {str(e)}"
        )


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
    raw_logs: Optional[str] = None,
    log_filename: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Trigger AI analysis for an incident
    
    ENHANCED: 
    - Uses LLM for intelligent root cause analysis
    - Can optionally provide logs for analysis
    - Service is auto-detected from logs if not set
    
    FIX 5: Block re-analysis - handled in ai_agent.analyze_incident()
    """
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    # This now uses LLM internally!
    analysis = await ai_service.analyze_incident(
        db, 
        incident,
        raw_logs=raw_logs,
        log_filename=log_filename
    )
    
    return analysis


@app.post("/api/incidents/{incident_id}/analyze-with-logs", response_model=AnalysisResponse)
async def analyze_incident_with_logs(
    incident_id: int,
    raw_logs: str = Form(...),
    log_filename: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    """
    NEW: Analyze incident with pasted logs (uses LLM)
    
    This is a convenience endpoint for frontend forms
    that need to send logs as form data
    """
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    analysis = await ai_service.analyze_incident(
        db,
        incident,
        raw_logs=raw_logs,
        log_filename=log_filename
    )
    
    return analysis


@app.post("/api/incidents/{incident_id}/analyze-with-log-file", response_model=AnalysisResponse)
async def analyze_incident_with_log_file(
    incident_id: int,
    log_file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    NEW: Analyze incident with uploaded log file (uses LLM)
    """
    incident = incident_service.get_incident(db, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    try:
        # Read file
        content = await log_file.read()
        raw_logs = content.decode('utf-8')
        
        # Analyze with logs (LLM-powered)
        analysis = await ai_service.analyze_incident(
            db,
            incident,
            raw_logs=raw_logs,
            log_filename=log_file.filename
        )
        
        return analysis
        
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Failed to analyze log file: {str(e)}"
        )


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


# ==================== LOG PARSING ENDPOINTS ====================

@app.post("/api/logs/parse")
async def parse_logs(
    raw_logs: str = Form(...),
    filename: Optional[str] = Form(None)
):
    """
    NEW: Parse logs and identify service without creating incident
    
    Useful for:
    - Testing log parsing
    - Previewing detected service before creating incident
    - Validating log format
    """
    try:
        logs, service, confidence, metadata = await log_tool.parse_and_identify(
            raw_logs, filename
        )
        
        return {
            "success": True,
            "service": service,
            "confidence": confidence,
            "log_count": len(logs),
            "metadata": metadata,
            "sample_logs": logs[:5] if len(logs) > 5 else logs
        }
        
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Failed to parse logs: {str(e)}"
        )


@app.post("/api/logs/parse-file")
async def parse_log_file(log_file: UploadFile = File(...)):
    """
    NEW: Parse uploaded log file and identify service
    """
    try:
        content = await log_file.read()
        raw_logs = content.decode('utf-8')
        
        logs, service, confidence, metadata = await log_tool.parse_and_identify(
            raw_logs, log_file.filename
        )
        
        return {
            "success": True,
            "filename": log_file.filename,
            "service": service,
            "confidence": confidence,
            "log_count": len(logs),
            "file_size": len(content),
            "metadata": metadata,
            "sample_logs": logs[:5] if len(logs) > 5 else logs
        }
        
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Failed to parse log file: {str(e)}"
        )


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
    FIX 3: Treat alerts as signals, not incidents
    Many alerts → one incident while it's open
    
    ENHANCED: Can include raw_logs in alert payload for auto-detection
    """
    # Check if logs are included in alert
    raw_logs = alert_data.get("raw_logs")
    log_filename = alert_data.get("log_filename")
    
    # If logs provided, detect service
    detected_service = None
    if raw_logs:
        try:
            _, detected_service, confidence, _ = await log_tool.parse_and_identify(
                raw_logs, log_filename
            )
            print(f"[Webhook] Auto-detected service from logs: {detected_service} ({confidence:.0%})")
        except Exception as e:
            print(f"[Webhook] Failed to parse logs: {e}")
    
    # Convert alert to incident data
    incident_data = IncidentCreate(
        title=alert_data.get("title", "Unknown Alert"),
        service=detected_service or alert_data.get("service", "unknown"),
        severity=alert_data.get("severity", "medium"),
        description=alert_data.get("description", ""),
        incident_metadata=alert_data
    )
    
    # FIX 3: create_incident will return existing open incident if found
    incident = incident_service.create_incident(db, incident_data)
    
    # Only trigger auto-analysis if:
    # 1. Severity is high/critical
    # 2. Incident status is still "investigating" (not already analyzed)
    if incident.severity in ["high", "critical"] and incident.status == "investigating":
        try:
            # Pass logs if available (will use LLM for analysis!)
            await ai_service.analyze_incident(
                db, 
                incident,
                raw_logs=raw_logs,
                log_filename=log_filename
            )
        except HTTPException as e:
            # Already analyzed, ignore
            print(f"[Webhook] Incident #{incident.id} already analyzed: {e.detail}")
    
    return {"success": True, "incident_id": incident.id, "service": incident.service}


# ==================== DOCUMENTATION ENDPOINTS ====================

@app.get("/api/docs/log-formats")
async def get_supported_log_formats():
    """
    NEW: Documentation for supported log formats
    """
    return {
        "supported_formats": [
            {
                "name": "CloudTrail JSON",
                "description": "AWS CloudTrail log format",
                "example": {
                    "Records": [
                        {
                            "eventSource": "rds.amazonaws.com",
                            "eventName": "DescribeDBInstances",
                            "awsRegion": "us-east-1"
                        }
                    ]
                },
                "detection": "Reads 'eventSource' field",
                "confidence": "95%"
            },
            {
                "name": "Generic JSONL",
                "description": "Line-by-line JSON logs",
                "example": '{"timestamp": "...", "service": "api-gateway", "message": "..."}',
                "detection": "Reads 'service', 'logGroup', or 'source' fields",
                "confidence": "100%"
            },
            {
                "name": "Plain Text",
                "description": "Unstructured text logs",
                "example": "[2025-12-29] ERROR - Connection to database failed",
                "detection": "Keyword matching in content",
                "confidence": "70-80%"
            }
        ],
        "service_override": "Can manually specify service to override auto-detection",
        "endpoints": {
            "parse_only": "/api/logs/parse",
            "create_incident": "/api/incidents/from-logs",
            "analyze_with_logs": "/api/incidents/{id}/analyze-with-logs"
        }
    }


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)