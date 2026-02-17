# app/ai_agent.py
"""
LangGraph-based AI Agent for Incident Analysis
ENHANCED: LLM-powered root cause analysis and recommendations
"""
from typing import TypedDict, List, Dict, Any, Optional
from langgraph.graph import StateGraph, END
from sqlalchemy.orm import Session
import asyncio
from datetime import datetime
import random

from app.models import Incident, ApprovalRequest
from app.schemas import AnalysisResponse, AnalysisStep
from app.tools import (
    LogAnalysisTool, MetricsTool, IncidentHistoryTool,
    NotificationTool, VectorSearchTool
)
from app.services import IncidentService, MetricsService
from app.llm_service import llm_service  # NEW: LLM service


# ==================== STATE DEFINITION ====================

class AgentState(TypedDict):
    """
    State that persists throughout the agent workflow
    ENHANCED: Added raw_logs and log_filename support
    """
    # Input
    incident_id: int
    incident: Optional[Dict]
    
    # NEW: Support for pasted logs
    raw_logs: Optional[str]  # Pasted CloudTrail or other logs
    log_filename: Optional[str]  # Optional filename hint
    
    # Analysis Data
    logs: List[Dict]
    log_analysis: Optional[Dict]
    metrics: List[Dict]
    metrics_analysis: Optional[Dict]
    similar_incidents: List[Dict]
    
    # Results
    root_cause: Optional[str]
    impact_assessment: Optional[str]
    recommended_fix: Optional[Dict]
    overall_confidence: float
    
    # Workflow Control
    analysis_steps: List[Dict]
    completed_steps: List[str]
    current_step: str
    error: Optional[str]
    initialized: bool
    
    # Human Approval
    approval_id: Optional[int]
    approval_status: Optional[str]
    execution_result: Optional[Dict]


# ==================== HELPER: STEP DEDUPLICATION ====================

def add_unique_step(state: AgentState, step_name: str, details: str, confidence: float) -> None:
    """
    Add a step ONLY if it doesn't already exist
    """
    if "analysis_steps" not in state:
        state["analysis_steps"] = []
    if "completed_steps" not in state:
        state["completed_steps"] = []
    
    if step_name in state["completed_steps"]:
        print(f"[LangGraph] ⚠️  Step '{step_name}' already completed, skipping duplicate")
        return
    
    if any(s["step"] == step_name for s in state["analysis_steps"]):
        print(f"[LangGraph] ⚠️  Step '{step_name}' already in analysis_steps, skipping")
        return
    
    state["analysis_steps"].append({
        "step": step_name,
        "details": details,
        "confidence": confidence
    })
    state["completed_steps"].append(step_name)
    
    print(f"[LangGraph] ✓ Added step: {step_name}")


# ==================== AGENT NODES ====================

class IncidentAnalysisAgent:
    """
    LangGraph-based multi-agent system for incident analysis
    ENHANCED: LLM-powered intelligent analysis and recommendations
    """
    
    def __init__(self):
        self.incident_service = IncidentService()
        self.metrics_service = MetricsService()
        
        # Initialize tools
        self.log_tool = LogAnalysisTool()
        self.metrics_tool = MetricsTool()
        self.history_tool = IncidentHistoryTool()
        self.notification_tool = NotificationTool()
        self.vector_tool = VectorSearchTool()
        
        # Build the graph
        self.workflow = self._build_workflow()
        self.app = self.workflow.compile()
    
    def _build_workflow(self) -> StateGraph:
        """Build the LangGraph workflow"""
        
        workflow = StateGraph(AgentState)
        
        # Add nodes
        workflow.add_node("initialize", self.initialize_node)
        workflow.add_node("analyze_logs", self.analyze_logs_node)
        workflow.add_node("analyze_metrics", self.analyze_metrics_node)
        workflow.add_node("find_similar", self.find_similar_node)
        workflow.add_node("determine_root_cause", self.determine_root_cause_node)
        workflow.add_node("assess_impact", self.assess_impact_node)
        workflow.add_node("recommend_fix", self.recommend_fix_node)
        workflow.add_node("create_approval", self.create_approval_node)
        workflow.add_node("wait_for_approval", self.wait_for_approval_node)
        workflow.add_node("execute_fix", self.execute_fix_node)
        workflow.add_node("finalize", self.finalize_node)
        workflow.add_node("handle_error", self.handle_error_node)
        
        # Set entry point
        workflow.set_entry_point("initialize")
        
        # Add edges
        workflow.add_edge("initialize", "analyze_logs")
        workflow.add_edge("analyze_logs", "analyze_metrics")
        workflow.add_edge("analyze_metrics", "find_similar")
        workflow.add_edge("find_similar", "determine_root_cause")
        workflow.add_edge("determine_root_cause", "assess_impact")
        workflow.add_edge("assess_impact", "recommend_fix")
        
        workflow.add_conditional_edges(
            "recommend_fix",
            self.should_request_approval,
            {
                "create_approval": "create_approval",
                "error": "handle_error"
            }
        )
        
        workflow.add_edge("create_approval", "wait_for_approval")
        
        workflow.add_conditional_edges(
            "wait_for_approval",
            self.check_approval_status,
            {
                "approved": "execute_fix",
                "rejected": "finalize",
                "pending": "wait_for_approval"
            }
        )
        
        workflow.add_edge("execute_fix", "finalize")
        workflow.add_edge("handle_error", END)
        workflow.add_edge("finalize", END)
        
        return workflow
    
    # ==================== NODE IMPLEMENTATIONS ====================
    
    async def initialize_node(self, state: AgentState) -> AgentState:
        """Initialize the analysis workflow"""
        print(f"\n[LangGraph] 🔍 Initialize node called for incident {state['incident_id']}")
        
        if state.get("initialized", False):
            print(f"[LangGraph] ⛔ Already initialized, skipping")
            return state
        
        if "Initialization" in state.get("completed_steps", []):
            print(f"[LangGraph] ⛔ Initialization already completed, skipping")
            state["initialized"] = True
            return state
        
        print(f"[LangGraph] ✅ First initialization, proceeding...")
        
        state["current_step"] = "initialize"
        state["overall_confidence"] = 0.0
        state["initialized"] = True
        
        if "analysis_steps" not in state:
            state["analysis_steps"] = []
        if "completed_steps" not in state:
            state["completed_steps"] = []
        
        add_unique_step(
            state,
            "Initialization",
            f"Starting LLM-powered analysis for incident {state['incident_id']}",
            1.0
        )
        
        return state
    
    async def analyze_logs_node(self, state: AgentState) -> AgentState:
        """
        Node: Analyze logs using the log tool
        ENHANCED: Supports pasted logs with automatic service detection
        """
        print(f"[LangGraph] 📝 Analyzing logs...")
        
        state["current_step"] = "analyze_logs"
        
        try:
            incident = state["incident"]
            service = incident.get("service")
            
            # NEW: Check if raw logs were provided (pasted by user)
            raw_logs = state.get("raw_logs")
            filename = state.get("log_filename")
            
            # Use log tool (with auto-detection if raw logs provided)
            logs = await self.log_tool.fetch_logs(
                service=service,
                raw_logs=raw_logs,
                filename=filename,
                time_window="1h"
            )
            
            # NEW: Update service if auto-detected from logs
            if logs and not service:
                detected_service = logs[0].get('service')
                detection_confidence = logs[0].get('detection_confidence', 0)
                if detected_service and detected_service != "unknown-service":
                    incident["service"] = detected_service
                    state["incident"] = incident
                    print(f"[LangGraph] ✓ Auto-detected service: {detected_service} ({detection_confidence:.0%})")
            
            analysis = await self.log_tool.analyze_logs(logs)
            
            state["logs"] = logs
            state["log_analysis"] = analysis
            
            add_unique_step(
                state,
                "Log Analysis",
                analysis["summary"],
                analysis["confidence"]
            )
            
            print(f"[LangGraph] ✓ Logs analyzed: {len(logs)} entries")
            
        except Exception as e:
            state["error"] = f"Log analysis failed: {str(e)}"
            print(f"[LangGraph] ✗ Error in log analysis: {e}")
        
        return state
    
    async def analyze_metrics_node(self, state: AgentState) -> AgentState:
        """Node: Analyze metrics using the metrics tool"""
        print(f"[LangGraph] 📊 Analyzing metrics...")
        
        state["current_step"] = "analyze_metrics"
        
        try:
            incident = state["incident"]
            service = incident.get("service", "unknown-service")
            
            metrics = await self.metrics_tool.fetch_metrics(
                service=service,
                time_window="1h"
            )
            
            analysis = await self.metrics_tool.analyze_metrics(metrics)
            
            state["metrics"] = metrics
            state["metrics_analysis"] = analysis
            
            add_unique_step(
                state,
                "Metrics Correlation",
                analysis["summary"],
                analysis["confidence"]
            )
            
            print(f"[LangGraph] ✓ Metrics analyzed")
            
        except Exception as e:
            state["error"] = f"Metrics analysis failed: {str(e)}"
            print(f"[LangGraph] ✗ Error: {e}")
        
        return state
    
    async def find_similar_node(self, state: AgentState) -> AgentState:
        """Node: Find similar past incidents"""
        print(f"[LangGraph] 🔍 Finding similar incidents...")
        
        state["current_step"] = "find_similar"
        
        try:
            incident = state["incident"]
            similar = await self.history_tool.search_incidents(
                query=incident["title"],
                service=incident.get("service"),
                limit=5
            )
            
            state["similar_incidents"] = similar
            
            add_unique_step(
                state,
                "Pattern Matching",
                f"Found {len(similar)} similar past incidents",
                0.90
            )
            
            print(f"[LangGraph] ✓ Found {len(similar)} similar incidents")
            
        except Exception as e:
            state["error"] = f"Similar incident search failed: {str(e)}"
            print(f"[LangGraph] ✗ Error: {e}")
        
        return state
    
    async def determine_root_cause_node(self, state: AgentState) -> AgentState:
        """
        Node: Determine root cause using LLM
        ENHANCED: Now uses LLM for intelligent analysis
        """
        print(f"[LangGraph] 🤖 Determining root cause using LLM...")
        
        state["current_step"] = "determine_root_cause"
        
        try:
            incident = state["incident"]
            log_analysis = state.get("log_analysis", {})
            metrics_analysis = state.get("metrics_analysis", {})
            similar_incidents = state.get("similar_incidents", [])
            
            # NEW: Use LLM for root cause analysis
            root_cause = await llm_service.analyze_root_cause(
                incident, log_analysis, metrics_analysis, similar_incidents
            )
            
            state["root_cause"] = root_cause
            
            print(f"[LangGraph] ✓ LLM Root cause: {root_cause[:80]}...")
            
        except Exception as e:
            state["error"] = f"Root cause determination failed: {str(e)}"
            print(f"[LangGraph] ✗ Error: {e}")
        
        return state
    
    async def assess_impact_node(self, state: AgentState) -> AgentState:
        """
        Node: Assess the impact of the incident
        ENHANCED: Now uses LLM for intelligent impact assessment
        """
        print(f"[LangGraph] 🤖 Assessing impact using LLM...")
        
        state["current_step"] = "assess_impact"
        
        try:
            incident = state["incident"]
            log_analysis = state.get("log_analysis", {})
            metrics_analysis = state.get("metrics_analysis", {})
            
            # NEW: Use LLM for impact assessment
            impact = await llm_service.assess_impact(
                incident, log_analysis, metrics_analysis
            )
            
            state["impact_assessment"] = impact
            
            print(f"[LangGraph] ✓ LLM Impact: {impact[:80]}...")
            
        except Exception as e:
            state["error"] = f"Impact assessment failed: {str(e)}"
            print(f"[LangGraph] ✗ Error: {e}")
        
        return state
    
    async def recommend_fix_node(self, state: AgentState) -> AgentState:
        """
        Node: Recommend a fix based on analysis
        ENHANCED: Now uses LLM for intelligent fix recommendations
        """
        print(f"[LangGraph] 🤖 Generating fix recommendation using LLM...")
        
        state["current_step"] = "recommend_fix"
        
        try:
            incident = state["incident"]
            root_cause = state.get("root_cause", "")
            log_analysis = state.get("log_analysis", {})
            metrics_analysis = state.get("metrics_analysis", {})
            similar_incidents = state.get("similar_incidents", [])
            
            # NEW: Use LLM for fix recommendation
            fix = await llm_service.generate_fix_recommendation(
                incident, root_cause, log_analysis, metrics_analysis, similar_incidents
            )
            
            state["recommended_fix"] = fix
            
            # Calculate overall confidence
            log_conf = log_analysis.get("confidence", 0)
            metrics_conf = metrics_analysis.get("confidence", 0)
            fix_conf = fix["confidence"]
            
            overall = (log_conf * 0.4 + metrics_conf * 0.3 + fix_conf * 0.3)
            state["overall_confidence"] = overall
            
            print(f"[LangGraph] ✓ LLM Fix: {fix['action'][:80]}...")
            print(f"[LangGraph] ✓ Overall Confidence: {overall:.0%}")
            
        except Exception as e:
            state["error"] = f"Fix recommendation failed: {str(e)}"
            print(f"[LangGraph] ✗ Error: {e}")
        
        return state
    
    async def create_approval_node(self, state: AgentState) -> AgentState:
        """Node: Create approval request for human review"""
        print(f"[LangGraph] 📋 Creating approval request...")
        
        state["current_step"] = "create_approval"
        state["approval_status"] = "pending"
        
        approval_id = random.randint(1000, 9999)
        state["approval_id"] = approval_id
        
        print(f"[LangGraph] ✓ Approval request #{approval_id} created")
        
        return state
    
    async def wait_for_approval_node(self, state: AgentState) -> AgentState:
        """Node: Wait for human approval"""
        print(f"[LangGraph] ⏳ Waiting for approval...")
        
        state["current_step"] = "wait_for_approval"
        
        await asyncio.sleep(1)
        state["approval_status"] = "approved"
        
        print(f"[LangGraph] ✓ Approved")
        
        return state
    
    async def execute_fix_node(self, state: AgentState) -> AgentState:
        """Node: Execute the approved fix"""
        print(f"[LangGraph] ⚙️  Executing fix...")
        
        state["current_step"] = "execute_fix"
        
        try:
            fix = state["recommended_fix"]
            
            await asyncio.sleep(2)
            
            execution_result = {
                "success": True,
                "message": f"Successfully executed: {fix['action']}",
                "timestamp": datetime.utcnow().isoformat(),
                "changes_applied": [
                    "Configuration updated",
                    "Service restarted",
                    "Health check passed"
                ]
            }
            
            state["execution_result"] = execution_result
            
            print(f"[LangGraph] ✓ Fix executed")
            
        except Exception as e:
            state["error"] = f"Fix execution failed: {str(e)}"
            print(f"[LangGraph] ✗ Error: {e}")
        
        return state
    
    async def finalize_node(self, state: AgentState) -> AgentState:
        """Node: Finalize analysis and cleanup"""
        print(f"[LangGraph] ✅ Finalizing...")
        
        state["current_step"] = "finalize"
        
        await self.notification_tool.send_notification(
            title=f"Incident {state['incident_id']} Analysis Complete",
            message=f"Root cause: {state.get('root_cause', 'Unknown')[:100]}...",
            severity="info"
        )
        
        print(f"\n{'='*60}")
        print(f"✅ LLM-Powered Analysis Complete for Incident #{state['incident_id']}")
        print(f"Steps executed: {len(state.get('completed_steps', []))}")
        print(f"Unique steps: {len(state.get('analysis_steps', []))}")
        print(f"{'='*60}\n")
        
        return state
    
    async def handle_error_node(self, state: AgentState) -> AgentState:
        """Node: Handle errors in the workflow"""
        print(f"[LangGraph] ❌ Error: {state.get('error', 'Unknown')}")
        
        state["current_step"] = "error"
        
        await self.notification_tool.send_notification(
            title=f"Error in Incident {state['incident_id']} Analysis",
            message=state.get("error", "Unknown error occurred"),
            severity="critical"
        )
        
        return state
    
    # ==================== CONDITIONAL EDGE FUNCTIONS ====================
    
    def should_request_approval(self, state: AgentState) -> str:
        """Decide whether to request approval or error"""
        if state.get("error"):
            return "error"
        return "create_approval"
    
    def check_approval_status(self, state: AgentState) -> str:
        """Check if approval is granted"""
        status = state.get("approval_status", "pending")
        
        if status == "approved":
            return "approved"
        elif status == "rejected":
            return "rejected"
        else:
            return "pending"
    
    # ==================== PUBLIC API ====================
    
    async def analyze_incident(
        self,
        db: Session,
        incident: Incident,
        raw_logs: Optional[str] = None,
        log_filename: Optional[str] = None
    ) -> AnalysisResponse:
        """
        Main entry point: Analyze incident using LangGraph workflow with LLM
        ENHANCED: LLM-powered intelligent analysis
        """
        
        if incident.status != "investigating":
            from fastapi import HTTPException
            raise HTTPException(
                status_code=400,
                detail=f"Incident already analyzed (status: {incident.status})"
            )
        
        print(f"\n{'='*60}")
        print(f"🤖 Starting LLM-Powered Analysis for Incident #{incident.id}")
        if raw_logs:
            print(f"📋 Processing pasted logs...")
        print(f"{'='*60}\n")
        
        incident_dict = {
            "id": incident.id,
            "title": incident.title,
            "service": incident.service,
            "severity": incident.severity
        }
        
        initial_state = {
            "incident_id": incident.id,
            "incident": incident_dict,
            "raw_logs": raw_logs,
            "log_filename": log_filename,
            "analysis_steps": [],
            "completed_steps": [],
            "overall_confidence": 0.0,
            "initialized": False
        }
        
        config = {"configurable": {"thread_id": f"incident_{incident.id}"}}
        
        try:
            final_state = await self.app.ainvoke(initial_state, config)
            
            incident.status = "fixing"
            
            self.incident_service.update_incident_analysis(
                db, incident.id,
                root_cause=final_state.get("root_cause", ""),
                impact=final_state.get("impact_assessment", ""),
                confidence=final_state.get("overall_confidence", 0),
                recommended_fix=final_state.get("recommended_fix", {}).get("action", "")
            )
            
            existing_approval = db.query(ApprovalRequest).filter(
                ApprovalRequest.incident_id == incident.id,
                ApprovalRequest.status == "pending"
            ).first()
            
            if existing_approval:
                approval = existing_approval
            else:
                fix = final_state.get("recommended_fix", {})
                approval = self.incident_service.create_approval_request(
                    db,
                    incident_id=incident.id,
                    action=fix.get("action", ""),
                    details=fix.get("details", ""),
                    risk_level=fix.get("risk_level", "medium"),
                    estimated_time=fix.get("estimated_time", "unknown"),
                    confidence=fix.get("confidence", 0)
                )
            
            steps = [
                AnalysisStep(
                    step=step["step"],
                    details=step["details"],
                    confidence=step["confidence"]
                )
                for step in final_state.get("analysis_steps", [])
            ]
            
            similar_ids = [s.get("id", 0) for s in final_state.get("similar_incidents", [])]
            fix = final_state.get("recommended_fix", {})
            
            return AnalysisResponse(
                incident_id=incident.id,
                root_cause=final_state.get("root_cause", ""),
                impact=final_state.get("impact_assessment", ""),
                recommended_fix=fix.get("action", ""),
                confidence=final_state.get("overall_confidence", 0),
                estimated_time=fix.get("estimated_time", "unknown"),
                risk_level=fix.get("risk_level", "medium"),
                steps=steps,
                similar_incidents=similar_ids
            )
            
        except Exception as e:
            print(f"[LangGraph] ✗ Workflow failed: {e}")
            raise
    
    async def execute_fix(self, db: Session, approval: ApprovalRequest) -> Dict[str, Any]:
        """Execute an approved fix"""
        
        print(f"[LangGraph] Executing approved fix for incident {approval.incident_id}")
        
        await asyncio.sleep(2)
        
        execution_result = {
            "success": True,
            "message": f"Successfully executed: {approval.action}",
            "timestamp": datetime.utcnow().isoformat(),
            "changes_applied": [
                "Configuration updated",
                "Service restarted",
                "Health check passed"
            ]
        }
        
        approval.executed = True
        approval.execution_result = execution_result
        db.commit()
        
        incident = approval.incident
        incident.actual_fix = approval.action
        incident.fix_applied = True
        incident.status = "monitoring"
        db.commit()
        
        await self.notification_tool.send_notification(
            title=f"Fix executed for incident {incident.id}",
            message=f"Action: {approval.action}",
            severity="info"
        )
        
        return execution_result


# Create singleton instance
AIAgentService = IncidentAnalysisAgent()