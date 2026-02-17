"""
Human Feedback Learning System
FOCUS: Learn from rejections and trigger re-investigation
NO AUTO-FIX: System only provides intelligent recommendations
"""
from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from datetime import datetime
from collections import Counter

from app.models import Incident, ApprovalRequest, LearningMetric


class FeedbackLearningService:
    """
    Service that learns from human feedback
    When REJECTED: Triggers re-investigation with learned constraints
    When APPROVED: Human implements fix in their own systems
    NO AUTO-EXECUTION: AutoSRE is analysis-only
    """
    
    def __init__(self):
        self.learning_enabled = True
    
    async def process_rejection(
        self,
        db: Session,
        approval: ApprovalRequest,
        rejection_comment: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Process rejection and prepare for re-investigation
        
        Returns instructions for re-investigation
        """
        print(f"\n{'='*60}")
        print(f"🚫 REJECTION RECEIVED - Preparing Re-Investigation")
        print(f"{'='*60}")
        
        incident = approval.incident
        
        # 1. ANALYZE WHY REJECTED
        rejection_analysis = self._analyze_rejection(
            incident=incident,
            approval=approval,
            comment=rejection_comment
        )
        
        print(f"[Feedback] 📊 Rejection Analysis:")
        print(f"  - Category: {rejection_analysis['category']}")
        print(f"  - Reason: {rejection_analysis['reason']}")
        print(f"  - Service: {incident.service}")
        
        # 2. UPDATE LEARNING METRICS
        self._update_learning_metrics(
            db=db,
            incident=incident,
            approval=approval,
            was_correct=False
        )
        
        # 3. STORE REJECTION FOR LEARNING
        self._store_rejection_pattern(
            db=db,
            incident=incident,
            approval=approval,
            rejection_analysis=rejection_analysis,
            comment=rejection_comment
        )
        
        # 4. GENERATE RE-INVESTIGATION CONSTRAINTS
        constraints = self._generate_reinvestigation_constraints(
            rejection_analysis=rejection_analysis,
            incident=incident
        )
        
        # 5. REVERT INCIDENT TO INVESTIGATING
        incident.status = "investigating"
        
        # Store re-investigation metadata
        if not incident.incident_metadata:
            incident.incident_metadata = {}
        
        incident.incident_metadata['re_investigation'] = {
            'count': incident.incident_metadata.get('re_investigation', {}).get('count', 0) + 1,
            'last_rejection_reason': rejection_comment,
            'constraints': constraints,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        from sqlalchemy.orm.attributes import flag_modified
        flag_modified(incident, 'incident_metadata')
        
        db.commit()
        
        re_investigation_count = incident.incident_metadata['re_investigation']['count']
        
        print(f"\n[Feedback] 🔄 Re-Investigation Prepared:")
        print(f"  - Incident #{incident.id} reverted to 'investigating'")
        print(f"  - Re-investigation count: {re_investigation_count}")
        print(f"  - New constraints applied")
        print(f"{'='*60}\n")
        
        return {
            "action": "re_investigate",
            "incident_status": "investigating",
            "re_investigation_count": re_investigation_count,
            "rejection_category": rejection_analysis['category'],
            "constraints": constraints,
            "message": "Incident returned for re-investigation. Human must trigger new analysis.",
            "next_steps": [
                f"Review rejection reason: {rejection_analysis['reason']}",
                "AI will avoid similar recommendations in re-analysis",
                f"Trigger new analysis: POST /api/incidents/{incident.id}/analyze",
                "NO AUTO-EXECUTION: Human implements approved fixes manually"
            ]
        }
    
    async def process_approval(
        self,
        db: Session,
        approval: ApprovalRequest
    ) -> Dict[str, Any]:
        """
        Process approval - NO EXECUTION, just learning
        Human implements fix in their own systems
        """
        print(f"\n[Feedback] ✅ APPROVAL RECEIVED - Recording Success")
        
        incident = approval.incident
        
        # Update learning metrics (positive feedback)
        self._update_learning_metrics(
            db=db,
            incident=incident,
            approval=approval,
            was_correct=True
        )
        
        # Store successful pattern
        self._store_success_pattern(
            db=db,
            incident=incident,
            approval=approval
        )
        
        # Update incident - ready for human implementation
        incident.status = "approved_for_human_implementation"
        
        # Store approval metadata
        if not incident.incident_metadata:
            incident.incident_metadata = {}
        
        incident.incident_metadata['approved_recommendation'] = {
            'action': approval.action,
            'details': approval.details,
            'approved_at': datetime.utcnow().isoformat(),
            'confidence': approval.confidence,
            'risk_level': approval.risk_level
        }
        
        from sqlalchemy.orm.attributes import flag_modified
        flag_modified(incident, 'incident_metadata')
        
        db.commit()
        
        print(f"[Feedback] ✓ Recommendation approved for human implementation")
        print(f"[Feedback] ✓ Incident #{incident.id} status: approved_for_human_implementation")
        
        return {
            "action": "human_implements",
            "incident_status": "approved_for_human_implementation",
            "approved_action": approval.action,
            "approved_details": approval.details,
            "message": "✅ Recommendation approved. Human must implement fix manually in their systems.",
            "next_steps": [
                "➡️  Human implements fix in their infrastructure (AutoSRE does NOT execute)",
                "➡️  Monitor incident resolution in your own systems",
                f"➡️  Mark as resolved when fixed: PUT /api/incidents/{incident.id}/status",
                "➡️  AutoSRE learns from this successful pattern"
            ],
            "implementation_guide": {
                "action": approval.action,
                "details": approval.details,
                "risk_level": approval.risk_level,
                "estimated_time": approval.estimated_time
            }
        }
    
    def _analyze_rejection(
        self,
        incident: Incident,
        approval: ApprovalRequest,
        comment: Optional[str]
    ) -> Dict[str, Any]:
        """Analyze WHY the recommendation was rejected"""
        
        analysis = {
            "category": "unknown",
            "reason": "",
            "service": incident.service,
            "severity": incident.severity
        }
        
        if not comment:
            analysis["category"] = "no_comment"
            analysis["reason"] = "Rejected without explanation"
            return analysis
        
        comment_lower = comment.lower()
        
        # Pattern matching for rejection reasons
        if any(word in comment_lower for word in ['risk', 'risky', 'dangerous']):
            analysis["category"] = "too_risky"
            analysis["reason"] = "Recommendation too risky"
        
        elif any(word in comment_lower for word in ['wrong', 'incorrect', 'not the issue']):
            analysis["category"] = "wrong_diagnosis"
            analysis["reason"] = "Root cause analysis incorrect"
        
        elif any(word in comment_lower for word in ['alternative', 'different', 'prefer']):
            analysis["category"] = "alternative_preferred"
            analysis["reason"] = "Human prefers different approach"
        
        elif any(word in comment_lower for word in ['incomplete', 'missing', 'more info']):
            analysis["category"] = "insufficient_analysis"
            analysis["reason"] = "Analysis needs more depth"
        
        else:
            analysis["category"] = "other"
            analysis["reason"] = comment[:200]
        
        return analysis
    
    def _generate_reinvestigation_constraints(
        self,
        rejection_analysis: Dict[str, Any],
        incident: Incident
    ) -> Dict[str, Any]:
        """Generate constraints for re-investigation based on rejection"""
        
        constraints = {
            "avoid_recommendations": [],
            "focus_areas": [],
            "additional_checks": []
        }
        
        category = rejection_analysis['category']
        
        if category == "too_risky":
            constraints["avoid_recommendations"].append("high_risk_changes")
            constraints["focus_areas"].append("find_low_risk_alternatives")
            constraints["additional_checks"].append("detailed_risk_assessment")
        
        elif category == "wrong_diagnosis":
            constraints["avoid_recommendations"].append("previous_root_cause")
            constraints["focus_areas"].append("gather_more_evidence")
            constraints["additional_checks"].append("verify_assumptions")
        
        elif category == "alternative_preferred":
            constraints["focus_areas"].append("provide_multiple_options")
            constraints["additional_checks"].append("explain_tradeoffs")
        
        elif category == "insufficient_analysis":
            constraints["focus_areas"].append("deeper_log_analysis")
            constraints["focus_areas"].append("more_metric_correlation")
            constraints["additional_checks"].append("check_dependencies")
        
        return constraints
    
    def _update_learning_metrics(
        self,
        db: Session,
        incident: Incident,
        approval: ApprovalRequest,
        was_correct: bool
    ):
        """Update learning metrics"""
        
        # Service-specific metric
        service_metric = f"recommendations_{incident.service}"
        self._update_metric(db, service_metric, was_correct)
        
        # Risk-level metric
        risk_metric = f"risk_{approval.risk_level}_recommendations"
        self._update_metric(db, risk_metric, was_correct)
        
        # Confidence calibration
        confidence_bucket = "high" if approval.confidence >= 0.85 else "medium"
        confidence_metric = f"confidence_{confidence_bucket}_accuracy"
        self._update_metric(db, confidence_metric, was_correct)
    
    def _update_metric(self, db: Session, metric_name: str, correct: bool):
        """Update or create a learning metric"""
        
        metric = db.query(LearningMetric).filter(
            LearningMetric.metric_name == metric_name
        ).first()
        
        if not metric:
            metric = LearningMetric(
                metric_name=metric_name,
                total_samples=0,
                correct_predictions=0,
                accuracy=0.0
            )
            db.add(metric)
        
        metric.total_samples += 1
        if correct:
            metric.correct_predictions += 1
        
        metric.accuracy = (metric.correct_predictions / metric.total_samples) * 100
        db.commit()
        
        status = "✓" if correct else "✗"
        print(f"[Feedback] {status} Updated '{metric_name}': {metric.accuracy:.1f}% accuracy")
    
    def _store_rejection_pattern(
        self,
        db: Session,
        incident: Incident,
        approval: ApprovalRequest,
        rejection_analysis: Dict[str, Any],
        comment: Optional[str]
    ):
        """Store rejection in incident metadata"""
        
        if not incident.incident_metadata:
            incident.incident_metadata = {}
        
        if 'rejection_history' not in incident.incident_metadata:
            incident.incident_metadata['rejection_history'] = []
        
        incident.incident_metadata['rejection_history'].append({
            'timestamp': datetime.utcnow().isoformat(),
            'rejected_action': approval.action,
            'category': rejection_analysis['category'],
            'reason': rejection_analysis['reason'],
            'comment': comment,
            'confidence': approval.confidence,
            'risk_level': approval.risk_level
        })
        
        from sqlalchemy.orm.attributes import flag_modified
        flag_modified(incident, 'incident_metadata')
        db.commit()
        
        print(f"[Feedback] 💾 Rejection stored for learning")
    
    def _store_success_pattern(
        self,
        db: Session,
        incident: Incident,
        approval: ApprovalRequest
    ):
        """Store successful approval"""
        
        if not incident.incident_metadata:
            incident.incident_metadata = {}
        
        incident.incident_metadata['approved_action'] = {
            'timestamp': datetime.utcnow().isoformat(),
            'action': approval.action,
            'confidence': approval.confidence,
            'risk_level': approval.risk_level
        }
        
        from sqlalchemy.orm.attributes import flag_modified
        flag_modified(incident, 'incident_metadata')
        db.commit()
        
        print(f"[Feedback] 💾 Success pattern stored")


# Global instance
feedback_service = FeedbackLearningService()