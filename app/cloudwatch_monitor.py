# app/cloudwatch_monitor.py
"""
CloudWatch Log Monitor - Background service that polls CloudWatch Logs for errors
and automatically creates incidents + triggers AI analysis.
"""
import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

from app.monitor_config import monitor_config
from app.database import SessionLocal
from app.models import Incident
from app.schemas import IncidentCreate
from app.services import IncidentService
from app.tools import LogAnalysisTool

logger = logging.getLogger(__name__)


class CloudWatchMonitor:
    """
    Background service that:
    1. Polls CloudWatch Logs for error patterns
    2. Creates incidents via IncidentService (with dedup)
    3. Triggers AI analysis via AIAgentService
    """

    def __init__(self):
        self.config = monitor_config
        self.incident_service = IncidentService()
        self.log_tool = LogAnalysisTool()
        self._task: Optional[asyncio.Task] = None
        self._running = False
        self._client = None

        # Track last poll timestamp per log group (epoch ms)
        self._last_timestamps: Dict[str, int] = {}

        # Stats
        self.stats = {
            "total_polls": 0,
            "total_errors_found": 0,
            "total_incidents_created": 0,
            "last_poll_time": None,
            "last_error": None,
            "started_at": None,
        }

    def _get_client(self):
        """Create or return cached boto3 CloudWatch Logs client"""
        if self._client is None:
            self._client = boto3.client(
                "logs",
                aws_access_key_id=self.config.aws_access_key_id,
                aws_secret_access_key=self.config.aws_secret_access_key,
                region_name=self.config.aws_region,
            )
        return self._client

    async def start(self):
        """Start the background polling loop"""
        if self._running:
            logger.warning("[CloudWatch Monitor] Already running")
            return

        if not self.config.ready:
            reasons = []
            if not self.config.enabled:
                reasons.append("CLOUDWATCH_MONITOR_ENABLED is not 'true'")
            if not self.config.aws_configured:
                reasons.append("AWS credentials not configured")
            if not self.config.log_groups:
                reasons.append("No CLOUDWATCH_LOG_GROUPS configured")
            logger.warning(
                f"[CloudWatch Monitor] Cannot start: {', '.join(reasons)}"
            )
            return

        self._running = True
        self.stats["started_at"] = datetime.now(timezone.utc).isoformat()
        self._task = asyncio.create_task(self._poll_loop())
        logger.info(
            f"[CloudWatch Monitor] Started - polling {len(self.config.log_groups)} "
            f"log group(s) every {self.config.poll_interval}s"
        )

    async def stop(self):
        """Stop the background polling loop"""
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        self._client = None
        logger.info("[CloudWatch Monitor] Stopped")

    async def poll_now(self) -> Dict[str, Any]:
        """Trigger an immediate poll (for testing / manual use)"""
        if not self.config.aws_configured:
            return {"error": "AWS credentials not configured"}
        if not self.config.log_groups:
            return {"error": "No log groups configured"}

        results = {}
        for log_group in self.config.log_groups:
            try:
                events = await self._poll_log_group(log_group)
                if events:
                    incident_ids = await self._process_error_batch(log_group, events)
                    results[log_group] = {
                        "errors_found": len(events),
                        "incidents_created": incident_ids,
                    }
                else:
                    results[log_group] = {"errors_found": 0}
            except Exception as e:
                results[log_group] = {"error": str(e)}

        return results

    @property
    def is_running(self) -> bool:
        return self._running and self._task is not None and not self._task.done()

    def get_status(self) -> Dict[str, Any]:
        """Get current monitor status"""
        return {
            "running": self.is_running,
            "config": self.config.to_dict(),
            "stats": self.stats,
            "last_timestamps": {
                group: datetime.fromtimestamp(ts / 1000, tz=timezone.utc).isoformat()
                for group, ts in self._last_timestamps.items()
            },
        }

    # ==================== INTERNAL ====================

    async def _poll_loop(self):
        """Main polling loop — runs as a background asyncio task"""
        logger.info("[CloudWatch Monitor] Poll loop started")

        while self._running:
            try:
                for log_group in self.config.log_groups:
                    if not self._running:
                        break

                    try:
                        events = await self._poll_log_group(log_group)
                        if events:
                            logger.info(
                                f"[CloudWatch Monitor] Found {len(events)} error(s) "
                                f"in {log_group}"
                            )
                            await self._process_error_batch(log_group, events)
                    except Exception as e:
                        logger.error(
                            f"[CloudWatch Monitor] Error polling {log_group}: {e}"
                        )
                        self.stats["last_error"] = f"{log_group}: {str(e)}"

                self.stats["total_polls"] += 1
                self.stats["last_poll_time"] = datetime.now(timezone.utc).isoformat()

            except Exception as e:
                logger.error(f"[CloudWatch Monitor] Poll cycle error: {e}")
                self.stats["last_error"] = str(e)

            # Wait for next poll interval
            try:
                await asyncio.sleep(self.config.poll_interval)
            except asyncio.CancelledError:
                break

        logger.info("[CloudWatch Monitor] Poll loop ended")

    async def _poll_log_group(self, log_group: str) -> List[Dict]:
        """
        Poll a single CloudWatch Log Group for error events.
        Uses FilterLogEvents with error pattern filtering.
        """
        client = self._get_client()

        # Start from last seen timestamp, or last 5 minutes for first poll
        start_time = self._last_timestamps.get(log_group)
        if start_time is None:
            start_time = int(
                (datetime.now(timezone.utc).timestamp() - 300) * 1000
            )

        # Build filter pattern for CloudWatch (OR-style)
        # CloudWatch filter syntax: ?"pattern1" ?"pattern2"
        filter_pattern = " ".join(
            f'?"{p}"' for p in self.config.error_patterns
        )

        try:
            # Run boto3 call in executor to avoid blocking the event loop
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: client.filter_log_events(
                    logGroupName=log_group,
                    startTime=start_time + 1,  # Don't re-fetch the last event
                    filterPattern=filter_pattern,
                    limit=100,
                    interleaved=True,
                ),
            )
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "ResourceNotFoundException":
                logger.warning(
                    f"[CloudWatch Monitor] Log group not found: {log_group}"
                )
                return []
            raise
        except NoCredentialsError:
            logger.error("[CloudWatch Monitor] AWS credentials invalid or expired")
            self.stats["last_error"] = "AWS credentials invalid"
            return []

        events = response.get("events", [])

        # Update last timestamp
        if events:
            max_ts = max(e["timestamp"] for e in events)
            self._last_timestamps[log_group] = max_ts

        return events

    async def _process_error_batch(
        self, log_group: str, events: List[Dict]
    ) -> List[int]:
        """
        Process a batch of error events:
        1. Group by log stream (to create one incident per stream)
        2. Create incident
        3. Optionally trigger AI analysis
        """
        # Import here to avoid circular import
        from app.ai_agent import AIAgentService

        # Group events by log stream
        streams: Dict[str, List[Dict]] = {}
        for event in events:
            stream = event.get("logStreamName", "unknown")
            streams.setdefault(stream, []).append(event)

        incident_ids = []
        db = SessionLocal()

        try:
            for stream_name, stream_events in streams.items():
                # Build raw log text from events
                raw_logs = "\n".join(
                    e.get("message", "") for e in stream_events
                )

                # Determine severity
                severity = self._classify_severity(stream_events)

                # Extract a meaningful title
                first_error = stream_events[0].get("message", "")[:200]
                title = f"CloudWatch Error: {log_group} - {first_error}"
                if len(title) > 500:
                    title = title[:497] + "..."

                # Detect service from log group name
                service = self._detect_service_from_log_group(log_group)

                # Create incident (dedup happens in service layer)
                incident_data = IncidentCreate(
                    title=title,
                    service=service,
                    severity=severity,
                    description=(
                        f"Auto-detected from CloudWatch Logs\n"
                        f"Log Group: {log_group}\n"
                        f"Log Stream: {stream_name}\n"
                        f"Error Count: {len(stream_events)}"
                    ),
                    incident_metadata={
                        "source": "cloudwatch_monitor",
                        "log_group": log_group,
                        "log_stream": stream_name,
                        "event_count": len(stream_events),
                        "auto_detected": True,
                    },
                )

                incident = self.incident_service.create_incident(db, incident_data)
                incident_ids.append(incident.id)
                self.stats["total_incidents_created"] += 1
                self.stats["total_errors_found"] += len(stream_events)

                logger.info(
                    f"[CloudWatch Monitor] Created incident #{incident.id} "
                    f"for {log_group}/{stream_name} "
                    f"({len(stream_events)} error events, severity={severity})"
                )

                # Auto-trigger AI analysis if enabled
                if (
                    self.config.auto_analyze
                    and incident.status == "investigating"
                ):
                    try:
                        await AIAgentService.analyze_incident(
                            db, incident, raw_logs=raw_logs
                        )
                        logger.info(
                            f"[CloudWatch Monitor] AI analysis triggered "
                            f"for incident #{incident.id}"
                        )
                    except Exception as e:
                        logger.warning(
                            f"[CloudWatch Monitor] AI analysis failed "
                            f"for incident #{incident.id}: {e}"
                        )
        finally:
            db.close()

        return incident_ids

    def _classify_severity(self, events: List[Dict]) -> str:
        """Classify severity based on error patterns in events"""
        messages = " ".join(e.get("message", "") for e in events).upper()

        if any(p in messages for p in ["FATAL", "CRITICAL", "OOM", "OUT OF MEMORY"]):
            return "critical"
        if any(
            p in messages
            for p in ["EXCEPTION", "TRACEBACK", "UNHANDLED", "PANIC"]
        ):
            return "high"
        if len(events) >= 10:
            return "high"  # High volume of errors
        return "medium"

    def _detect_service_from_log_group(self, log_group: str) -> str:
        """
        Extract service name from CloudWatch log group naming convention.
        Common patterns:
          /aws/lambda/function-name
          /aws/ecs/cluster/service
          /aws/rds/instance/...
          /application/service-name
        """
        parts = log_group.strip("/").split("/")

        if len(parts) >= 3 and parts[0] == "aws":
            # /aws/lambda/my-func → "lambda-my-func"
            # /aws/ecs/cluster → "ecs-cluster"
            return f"{parts[1]}-{parts[2]}"
        if len(parts) >= 2:
            return parts[-1]
        return log_group.strip("/").replace("/", "-") or "unknown"


# Singleton
cloudwatch_monitor = CloudWatchMonitor()
