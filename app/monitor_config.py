# app/monitor_config.py
"""
Configuration for CloudWatch Log Monitoring
All settings loaded from environment variables
"""
import os
from typing import List


class MonitorConfig:
    """CloudWatch monitor configuration from env vars"""

    def __init__(self):
        # AWS credentials
        self.aws_access_key_id = os.getenv("AWS_ACCESS_KEY_ID", "")
        self.aws_secret_access_key = os.getenv("AWS_SECRET_ACCESS_KEY", "")
        self.aws_region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")

        # CloudWatch settings
        self.enabled = os.getenv("CLOUDWATCH_MONITOR_ENABLED", "false").lower() == "true"
        self.poll_interval = int(os.getenv("CLOUDWATCH_POLL_INTERVAL", "60"))
        self.auto_analyze = os.getenv("CLOUDWATCH_AUTO_ANALYZE", "true").lower() == "true"

        # Log groups to monitor (comma-separated)
        log_groups_raw = os.getenv("CLOUDWATCH_LOG_GROUPS", "")
        self.log_groups: List[str] = [
            g.strip() for g in log_groups_raw.split(",") if g.strip()
        ]

        # Error patterns to filter for (comma-separated)
        patterns_raw = os.getenv(
            "CLOUDWATCH_ERROR_PATTERNS",
            "ERROR,FATAL,Exception,Traceback,CRITICAL"
        )
        self.error_patterns: List[str] = [
            p.strip() for p in patterns_raw.split(",") if p.strip()
        ]

    @property
    def aws_configured(self) -> bool:
        return bool(self.aws_access_key_id and self.aws_secret_access_key)

    @property
    def ready(self) -> bool:
        return self.enabled and self.aws_configured and len(self.log_groups) > 0

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "aws_configured": self.aws_configured,
            "aws_region": self.aws_region,
            "log_groups": self.log_groups,
            "poll_interval_seconds": self.poll_interval,
            "error_patterns": self.error_patterns,
            "auto_analyze": self.auto_analyze,
            "ready": self.ready,
        }


# Singleton
monitor_config = MonitorConfig()
