"""
Tools for AI agents - MCP-style interface
Each tool has a strict interface and can be mocked for safety
ENHANCED: Automatic service identification from CloudTrail and other log formats
"""
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timedelta
from collections import Counter
import random
import asyncio
import json
import re


class ServiceIdentifier:
    """
    Automatically identify service from logs
    Supports: CloudTrail, ELK, Splunk, CloudWatch, generic logs
    """
    
    # CloudTrail service patterns
    CLOUDTRAIL_SERVICES = {
        'ec2.amazonaws.com': 'ec2',
        'rds.amazonaws.com': 'rds',
        's3.amazonaws.com': 's3',
        'lambda.amazonaws.com': 'lambda',
        'dynamodb.amazonaws.com': 'dynamodb',
        'ecs.amazonaws.com': 'ecs',
        'eks.amazonaws.com': 'eks',
        'elasticloadbalancing.amazonaws.com': 'elb',
        'apigateway.amazonaws.com': 'api-gateway',
        'cloudfront.amazonaws.com': 'cloudfront',
        'cognito-idp.amazonaws.com': 'cognito',
        'secretsmanager.amazonaws.com': 'secrets-manager',
        'cloudtrail.amazonaws.com': 'cloudtrail',
        'iam.amazonaws.com': 'iam',
        'cloudwatch.amazonaws.com': 'cloudwatch',
        'sns.amazonaws.com': 'sns',
        'sqs.amazonaws.com': 'sqs'
    }
    
    # Generic service keywords
    SERVICE_KEYWORDS = {
        'api-gateway': ['api', 'gateway', 'rest', 'graphql', 'endpoint'],
        'database': ['postgres', 'mysql', 'mongodb', 'db', 'database', 'rds'],
        'payment-service': ['payment', 'stripe', 'paypal', 'transaction'],
        'auth-service': ['auth', 'oauth', 'jwt', 'login', 'authentication'],
        'cache-service': ['redis', 'memcached', 'cache'],
        'queue-service': ['sqs', 'kafka', 'rabbitmq', 'queue', 'message'],
        'storage-service': ['s3', 'storage', 'blob', 'bucket'],
        'lambda-service': ['lambda', 'function', 'serverless'],
        'frontend-service': ['frontend', 'ui', 'webapp', 'client'],
        'backend-service': ['backend', 'server', 'worker']
    }
    
    @staticmethod
    def identify_from_logs(
        logs: List[Dict[str, Any]],
        filename: Optional[str] = None
    ) -> Tuple[str, float]:
        """
        Identify service from logs with confidence score
        Returns: (service_name, confidence)
        """
        if not logs:
            return "unknown-service", 0.0
        
        service_votes = Counter()
        
        # Strategy 1: Check explicit fields in each log
        for log in logs:
            # CloudTrail format
            if 'eventSource' in log:
                event_source = log['eventSource']
                service = ServiceIdentifier.CLOUDTRAIL_SERVICES.get(
                    event_source,
                    event_source.replace('.amazonaws.com', '').replace('.', '-')
                )
                service_votes[service] += 3  # High confidence
            
            # Standard log fields
            for field in ['service', 'serviceName', 'logGroup', 'source', 'application', 'app']:
                if field in log and log[field]:
                    service_votes[str(log[field]).lower()] += 2
            
            # AWS resource names
            if 'resources' in log and isinstance(log['resources'], list):
                for resource in log['resources']:
                    if isinstance(resource, dict) and 'type' in resource:
                        resource_type = resource['type'].split(':')[0] if ':' in resource['type'] else resource['type']
                        service_votes[resource_type.lower()] += 1
            
            # Check message/errorMessage content
            for msg_field in ['message', 'errorMessage', 'responseElements']:
                if msg_field in log:
                    msg = str(log[msg_field]).lower()
                    for service_name, keywords in ServiceIdentifier.SERVICE_KEYWORDS.items():
                        if any(kw in msg for kw in keywords):
                            service_votes[service_name] += 1
        
        # Strategy 2: Filename analysis
        if filename:
            filename_lower = filename.lower()
            
            # Check for service keywords in filename
            for service_name, keywords in ServiceIdentifier.SERVICE_KEYWORDS.items():
                if any(kw in filename_lower for kw in keywords):
                    service_votes[service_name] += 2
            
            # CloudTrail filename patterns
            for aws_service, short_name in ServiceIdentifier.CLOUDTRAIL_SERVICES.items():
                if short_name in filename_lower:
                    service_votes[short_name] += 2
        
        # Calculate confidence
        if not service_votes:
            return "unknown-service", 0.3
        
        most_common = service_votes.most_common(1)[0]
        service_name = most_common[0]
        vote_count = most_common[1]
        total_votes = sum(service_votes.values())
        
        confidence = min(vote_count / total_votes, 1.0)
        
        # Boost confidence if overwhelmingly clear
        if vote_count > len(logs) * 0.8:
            confidence = min(confidence + 0.15, 0.98)
        
        return service_name, confidence
    
    @staticmethod
    def extract_metadata(logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Extract useful metadata from logs"""
        if not logs:
            return {}
        
        metadata = {
            'log_count': len(logs),
            'time_range': {},
            'regions': set(),
            'users': set(),
            'error_codes': Counter(),
            'event_types': Counter()
        }
        
        timestamps = []
        
        for log in logs:
            # Timestamps
            for ts_field in ['timestamp', 'eventTime', '@timestamp', 'time']:
                if ts_field in log:
                    timestamps.append(log[ts_field])
                    break
            
            # Regions (CloudTrail)
            if 'awsRegion' in log:
                metadata['regions'].add(log['awsRegion'])
            
            # Users (CloudTrail)
            if 'userIdentity' in log and isinstance(log['userIdentity'], dict):
                if 'userName' in log['userIdentity']:
                    metadata['users'].add(log['userIdentity']['userName'])
            
            # Error codes
            if 'errorCode' in log:
                metadata['error_codes'][log['errorCode']] += 1
            
            # Event types (CloudTrail)
            if 'eventName' in log:
                metadata['event_types'][log['eventName']] += 1
        
        # Calculate time range
        if timestamps:
            metadata['time_range'] = {
                'start': min(timestamps),
                'end': max(timestamps)
            }
        
        # Convert sets to lists for JSON serialization
        metadata['regions'] = list(metadata['regions'])
        metadata['users'] = list(metadata['users'])
        metadata['error_codes'] = dict(metadata['error_codes'].most_common(5))
        metadata['event_types'] = dict(metadata['event_types'].most_common(10))
        
        return metadata


class LogAnalysisTool:
    """Tool for fetching and analyzing logs with automatic service detection"""
    
    async def parse_and_identify(
        self,
        raw_logs: str,
        filename: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], str, float, Dict[str, Any]]:
        """
        Parse raw log data and automatically identify service
        Returns: (parsed_logs, service_name, confidence, metadata)
        """
        print(f"[LogTool] 🔍 Parsing logs and identifying service...")
        
        # Parse logs (JSON, CloudTrail, or plain text)
        parsed_logs = []
        
        try:
            # Try JSON array or object
            logs_data = json.loads(raw_logs)
            
            if isinstance(logs_data, list):
                parsed_logs = logs_data
            elif isinstance(logs_data, dict):
                # CloudTrail format: {"Records": [...]}
                if 'Records' in logs_data:
                    parsed_logs = logs_data['Records']
                    print(f"[LogTool] ✓ Detected CloudTrail format")
                # Single log entry
                else:
                    parsed_logs = [logs_data]
                    
        except json.JSONDecodeError:
            # Try line-by-line JSON (JSONL format)
            print(f"[LogTool] Trying line-by-line JSON parsing...")
            for line in raw_logs.strip().split('\n'):
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed_logs.append(json.loads(line))
                except:
                    # Plain text log - create structured format
                    parsed_logs.append({
                        'message': line,
                        'timestamp': datetime.utcnow().isoformat(),
                        'level': 'INFO'
                    })
        
        if not parsed_logs:
            print(f"[LogTool] ✗ No logs could be parsed")
            return [], "unknown-service", 0.0, {}
        
        # Identify service
        service_name, confidence = ServiceIdentifier.identify_from_logs(
            parsed_logs,
            filename
        )
        
        # Extract metadata
        metadata = ServiceIdentifier.extract_metadata(parsed_logs)
        
        print(f"[LogTool] ✓ Parsed {len(parsed_logs)} log entries")
        print(f"[LogTool] ✓ Identified service: {service_name} (confidence: {confidence:.0%})")
        
        return parsed_logs, service_name, confidence, metadata
    
    async def fetch_logs(
        self,
        service: Optional[str] = None,
        raw_logs: Optional[str] = None,
        filename: Optional[str] = None,
        time_window: str = "1h",
        limit: int = 1000
    ) -> List[Dict[str, Any]]:
        """
        Fetch logs from logging system OR parse provided logs
        In production: connects to ELK, Splunk, CloudWatch, etc.
        
        NEW: If raw_logs provided, parse and auto-detect service
        """
        # NEW: Handle pasted/uploaded logs
        if raw_logs:
            parsed_logs, detected_service, confidence, metadata = await self.parse_and_identify(
                raw_logs, filename
            )
            
            # Use detected service if none provided
            if not service:
                service = detected_service
                print(f"[LogTool] 🎯 Auto-detected service: {service} ({confidence:.0%} confidence)")
            
            # Enrich logs with metadata
            for log in parsed_logs:
                if 'service' not in log:
                    log['service'] = service
                if 'detection_confidence' not in log:
                    log['detection_confidence'] = confidence
                if 'metadata' not in log:
                    log['metadata'] = metadata
            
            return parsed_logs[:limit]
        
        # ORIGINAL: Fetch from monitoring system (mock)
        print(f"[LogTool] Fetching logs for {service} (last {time_window})")
        
        # Simulate log fetching delay
        await asyncio.sleep(0.5)
        
        # Mock log data
        log_levels = ["INFO", "WARN", "ERROR", "DEBUG"]
        logs = []
        
        num_logs = random.randint(100, 1000)
        error_count = 0
        
        for i in range(min(num_logs, limit)):
            # Increase error probability for certain issues
            if "database" in service.lower():
                level = random.choices(
                    log_levels,
                    weights=[50, 20, 25, 5]  # More errors
                )[0]
            else:
                level = random.choices(
                    log_levels,
                    weights=[70, 15, 10, 5]  # Normal
                )[0]
            
            if level == "ERROR":
                error_count += 1
                messages = [
                    "Connection timeout to database",
                    "Query execution failed",
                    "Pool exhausted, waiting for connection",
                    "Max connections reached",
                    "Request timeout after 30s"
                ]
                message = random.choice(messages)
            elif level == "WARN":
                messages = [
                    "High CPU utilization detected",
                    "Memory usage above threshold",
                    "Slow query detected",
                    "Response time degradation"
                ]
                message = random.choice(messages)
            else:
                message = f"Service {service} processing request"
            
            logs.append({
                "timestamp": (datetime.utcnow() - timedelta(minutes=random.randint(0, 60))).isoformat(),
                "level": level,
                "service": service,
                "message": message,
                "metadata": {
                    "thread_id": f"thread-{random.randint(1, 10)}",
                    "request_id": f"req-{random.randint(1000, 9999)}"
                }
            })
        
        return sorted(logs, key=lambda x: x["timestamp"], reverse=True)
    
    async def analyze_logs(self, logs: List[Dict]) -> Dict[str, Any]:
        """
        Analyze logs to find patterns and anomalies
        In production: uses ML models or LLMs
        """
        print(f"[LogTool] Analyzing {len(logs)} log entries")
        
        await asyncio.sleep(0.3)
        
        # Count by level
        level_counts = {}
        error_patterns = []
        cloudtrail_patterns = []
        
        for log in logs:
            # Standard log level
            level = log.get("level", "INFO")
            level_counts[level] = level_counts.get(level, 0) + 1
            
            if level == "ERROR":
                msg = log.get("message", "")
                if msg and msg not in error_patterns:
                    error_patterns.append(msg)
            
            # CloudTrail specific analysis
            if 'errorCode' in log:
                error_code = log['errorCode']
                cloudtrail_patterns.append(f"Error: {error_code}")
            
            if 'eventName' in log:
                event_name = log['eventName']
                # Track failed actions
                if log.get('errorCode') or log.get('errorMessage'):
                    cloudtrail_patterns.append(f"Failed {event_name}")
        
        total = len(logs)
        error_rate = (level_counts.get("ERROR", 0) / total * 100) if total > 0 else 0
        
        # Identify patterns
        patterns_found = []
        log_text = str(logs).lower()
        
        if "timeout" in log_text:
            patterns_found.append("Connection timeout pattern detected")
        if "pool" in log_text:
            patterns_found.append("Connection pool issues identified")
        if "memory" in log_text:
            patterns_found.append("Memory-related warnings present")
        if "accessdenied" in log_text.replace(" ", ""):
            patterns_found.append("Access denied errors detected")
        if "throttling" in log_text:
            patterns_found.append("API throttling detected")
        
        # Add CloudTrail patterns
        if cloudtrail_patterns:
            patterns_found.extend(cloudtrail_patterns[:5])
        
        return {
            "total_logs": len(logs),
            "level_distribution": level_counts,
            "error_rate": error_rate,
            "error_patterns": error_patterns[:5],  # Top 5
            "patterns_found": patterns_found[:10],  # Top 10
            "summary": f"Analyzed {len(logs)} logs, found {error_rate:.1f}% error rate with {len(error_patterns)} unique error patterns",
            "confidence": 0.92 if error_rate > 0 else 0.80,
            "service_identified": logs[0].get('service', 'unknown') if logs else 'unknown'
        }


class MetricsTool:
    """Tool for fetching and analyzing metrics"""
    
    async def fetch_metrics(
        self,
        service: str,
        time_window: str = "1h",
        metrics: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """
        Fetch metrics from monitoring system
        In production: connects to Prometheus, Datadog, etc.
        """
        print(f"[MetricsTool] Fetching metrics for {service}")
        
        await asyncio.sleep(0.4)
        
        # Default metrics to fetch
        if not metrics:
            metrics = ["cpu", "memory", "requests", "latency", "errors"]
        
        metric_data = []
        
        # Generate mock metric data
        for metric_name in metrics:
            for i in range(60):  # 60 data points
                timestamp = datetime.utcnow() - timedelta(minutes=60-i)
                
                if metric_name == "cpu":
                    value = random.uniform(60, 95) if "api" in service else random.uniform(40, 70)
                elif metric_name == "memory":
                    value = random.uniform(70, 90)
                elif metric_name == "requests":
                    value = random.uniform(100, 500)
                elif metric_name == "latency":
                    value = random.uniform(50, 300) if "database" in service else random.uniform(20, 100)
                elif metric_name == "errors":
                    value = random.uniform(0, 20)
                else:
                    value = random.uniform(0, 100)
                
                metric_data.append({
                    "timestamp": timestamp.isoformat(),
                    "metric": metric_name,
                    "value": value,
                    "service": service
                })
        
        return metric_data
    
    async def analyze_metrics(self, metrics: List[Dict]) -> Dict[str, Any]:
        """
        Analyze metrics to find anomalies
        In production: uses statistical analysis or ML
        """
        print(f"[MetricsTool] Analyzing {len(metrics)} metric points")
        
        await asyncio.sleep(0.3)
        
        # Group by metric type
        grouped = {}
        for m in metrics:
            metric_type = m["metric"]
            if metric_type not in grouped:
                grouped[metric_type] = []
            grouped[metric_type].append(m["value"])
        
        anomalies = []
        
        for metric_type, values in grouped.items():
            avg = sum(values) / len(values)
            max_val = max(values)
            
            # Detect anomalies
            if metric_type == "cpu" and avg > 80:
                anomalies.append(f"High CPU usage: {avg:.1f}% average")
            elif metric_type == "memory" and avg > 85:
                anomalies.append(f"High memory usage: {avg:.1f}%")
            elif metric_type == "latency" and avg > 200:
                anomalies.append(f"High latency: {avg:.1f}ms average")
            elif metric_type == "errors" and avg > 5:
                anomalies.append(f"Elevated error rate: {avg:.1f}%")
        
        return {
            "metrics_analyzed": len(metrics),
            "metric_types": list(grouped.keys()),
            "anomalies": anomalies,
            "latency_increase": "300%" if "latency" in grouped else None,
            "affected_users": random.randint(100, 1000) if anomalies else 0,
            "summary": f"Found {len(anomalies)} metric anomalies",
            "confidence": 0.88 if anomalies else 0.75
        }


class IncidentHistoryTool:
    """Tool for searching past incidents"""
    
    async def search_incidents(
        self,
        query: str,
        service: Optional[str] = None,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Search past incidents
        In production: queries incident database with semantic search
        """
        print(f"[HistoryTool] Searching for similar incidents: {query}")
        
        await asyncio.sleep(0.3)
        
        # Mock similar incidents
        similar = [
            {
                "id": random.randint(100, 999),
                "title": "Database connection pool exhaustion",
                "service": service or "postgres-main",
                "resolution": "Increased max_connections from 100 to 150",
                "success_rate": 0.95,
                "resolved_in": "12 min"
            },
            {
                "id": random.randint(100, 999),
                "title": "High CPU on API gateway during traffic spike",
                "service": "api-gateway",
                "resolution": "Enabled autoscaling and added 2 instances",
                "success_rate": 0.92,
                "resolved_in": "8 min"
            }
        ]
        
        return similar[:limit]


class NotificationTool:
    """Tool for sending notifications"""
    
    async def send_notification(
        self,
        title: str,
        message: str,
        severity: str = "info",
        channels: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Send notifications
        In production: integrates with Slack, PagerDuty, email, etc.
        """
        if not channels:
            channels = ["slack", "email"]
        
        print(f"[NotificationTool] Sending {severity} notification: {title}")
        
        await asyncio.sleep(0.2)
        
        return {
            "success": True,
            "channels": channels,
            "message_id": f"msg-{random.randint(1000, 9999)}",
            "sent_at": datetime.utcnow().isoformat()
        }


class VectorSearchTool:
    """Tool for vector similarity search"""
    
    async def find_similar(
        self,
        query_embedding: List[float],
        limit: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Find similar items using vector search
        In production: uses Chroma, Pinecone, FAISS, etc.
        """
        print(f"[VectorTool] Searching for similar incidents")
        
        await asyncio.sleep(0.3)
        
        # Mock results
        results = []
        for i in range(limit):
            results.append({
                "id": random.randint(1, 100),
                "score": random.uniform(0.7, 0.95),
                "metadata": {
                    "service": random.choice(["api-gateway", "database", "payment-service"]),
                    "resolved": True
                }
            })
        
        return sorted(results, key=lambda x: x["score"], reverse=True)
    
    async def create_embedding(self, text: str) -> List[float]:
        """
        Create embedding for text
        In production: uses OpenAI, Cohere, or local models
        """
        # Mock embedding (in reality, this would be 1536 dimensions for OpenAI)
        return [random.random() for _ in range(128)]


class ExecutionTool:
    """Tool for executing infrastructure changes"""
    
    async def execute_command(
        self,
        command: str,
        target: str,
        dry_run: bool = True
    ) -> Dict[str, Any]:
        """
        Execute infrastructure commands
        In production: integrates with Kubernetes, Terraform, etc.
        ALWAYS requires human approval in production
        """
        print(f"[ExecutionTool] {'DRY RUN: ' if dry_run else ''}Executing: {command} on {target}")
        
        await asyncio.sleep(1.0)
        
        if dry_run:
            return {
                "dry_run": True,
                "command": command,
                "target": target,
                "estimated_impact": "Service restart required",
                "estimated_downtime": "< 30 seconds"
            }
        
        return {
            "success": True,
            "command": command,
            "target": target,
            "executed_at": datetime.utcnow().isoformat(),
            "output": "Command executed successfully"
        }