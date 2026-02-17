# app/llm_service.py
"""
LLM Service for generating intelligent incident analysis and recommendations
OpenAI GPT-4 with Retry Logic and Rate Limit Handling
"""
import os
import json
import asyncio
from typing import Dict, Any, List
import httpx
from datetime import datetime, timedelta


class LLMService:
    """
    Service for interacting with OpenAI GPT-4 to generate intelligent recommendations
    ENHANCED: Retry logic, rate limiting, and exponential backoff
    """
    
    def __init__(self):
        self.openai_key = os.getenv("OPENAI_API_KEY")
        self.model = os.getenv("OPENAI_MODEL", "gpt-4-turbo-preview")
        
        # Rate limiting configuration
        self.max_retries = 3
        self.base_delay = 2  # seconds
        self.max_delay = 60  # seconds
        self.last_request_time = None
        self.min_request_interval = 1.0  # minimum seconds between requests
        
        # Validate configuration
        if not self.openai_key:
            print("⚠️  OPENAI_API_KEY not set, LLM features will be disabled")
            print("⚠️  Get your API key from: https://platform.openai.com/api-keys")
            self.enabled = False
        else:
            self.enabled = True
            print(f"🤖 LLM Service initialized with OpenAI {self.model}")
            print(f"🔄 Retry configuration: max_retries={self.max_retries}, base_delay={self.base_delay}s")
    
    # ==================== RATE LIMITING ====================
    
    async def _wait_for_rate_limit(self):
        """Implement simple rate limiting between requests"""
        if self.last_request_time:
            elapsed = (datetime.now() - self.last_request_time).total_seconds()
            if elapsed < self.min_request_interval:
                wait_time = self.min_request_interval - elapsed
                print(f"⏱️  Rate limiting: waiting {wait_time:.1f}s before next request")
                await asyncio.sleep(wait_time)
        
        self.last_request_time = datetime.now()
    
    def _calculate_backoff_delay(self, retry_count: int) -> float:
        """Calculate exponential backoff delay with jitter"""
        import random
        
        # Exponential backoff: 2^retry_count * base_delay
        delay = min(self.base_delay * (2 ** retry_count), self.max_delay)
        
        # Add jitter (±20%) to prevent thundering herd
        jitter = delay * 0.2 * (random.random() * 2 - 1)
        
        return delay + jitter
    
    # ==================== PUBLIC API METHODS ====================
    
    async def analyze_root_cause(
        self,
        incident: Dict[str, Any],
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any],
        similar_incidents: List[Dict[str, Any]]
    ) -> str:
        """
        Use OpenAI GPT-4 to determine the root cause based on all available evidence
        """
        if not self.enabled:
            return self._mock_root_cause_analysis(incident, log_analysis)
        
        prompt = self._build_root_cause_prompt(
            incident, log_analysis, metrics_analysis, similar_incidents
        )
        
        try:
            response = await self._call_openai_with_retry(
                prompt,
                system_message="You are an expert SRE analyzing production incidents. Provide concise, actionable root cause analysis in 2-3 sentences. Focus on technical accuracy and specific details."
            )
            return response.strip()
        except Exception as e:
            print(f"❌ OpenAI API failed after retries: {e}, falling back to rule-based analysis")
            return self._mock_root_cause_analysis(incident, log_analysis)
    
    async def generate_fix_recommendation(
        self,
        incident: Dict[str, Any],
        root_cause: str,
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any],
        similar_incidents: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Use OpenAI GPT-4 to generate intelligent fix recommendations
        """
        if not self.enabled:
            return self._mock_fix_recommendation(incident, similar_incidents)
        
        prompt = self._build_fix_recommendation_prompt(
            incident, root_cause, log_analysis, metrics_analysis, similar_incidents
        )
        
        try:
            response = await self._call_openai_with_retry(
                prompt,
                system_message="You are an expert SRE generating fix recommendations. Return ONLY a valid JSON object with: action, details, risk_level (low/medium/high), estimated_time, confidence (0-1), and reasoning. No markdown, no code blocks, just pure JSON."
            )
            
            # Clean response (remove markdown if present)
            response = response.strip()
            if response.startswith("```json"):
                response = response.split("```json")[1].split("```")[0].strip()
            elif response.startswith("```"):
                response = response.split("```")[1].split("```")[0].strip()
            
            # Parse JSON response
            fix = json.loads(response)
            
            # Validate and ensure all required fields exist
            return {
                "action": fix.get("action", "Manual investigation required"),
                "details": fix.get("details", ""),
                "risk_level": fix.get("risk_level", "medium"),
                "estimated_time": fix.get("estimated_time", "unknown"),
                "confidence": float(fix.get("confidence", 0.75)),
                "reasoning": fix.get("reasoning", "")
            }
        except json.JSONDecodeError as e:
            print(f"❌ Failed to parse OpenAI JSON response: {e}")
            print(f"Raw response: {response[:200]}")
            # Try to extract useful info from non-JSON response
            return {
                "action": response[:200] if len(response) > 0 else "Manual investigation required",
                "details": response,
                "risk_level": "medium",
                "estimated_time": "unknown",
                "confidence": 0.70,
                "reasoning": "GPT-4 generated recommendation (JSON parsing failed)"
            }
        except Exception as e:
            print(f"❌ OpenAI API failed after retries: {e}, falling back to rule-based recommendation")
            return self._mock_fix_recommendation(incident, similar_incidents)
    
    async def assess_impact(
        self,
        incident: Dict[str, Any],
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any]
    ) -> str:
        """
        Use OpenAI GPT-4 to assess incident impact
        """
        if not self.enabled:
            return self._mock_impact_assessment(log_analysis, metrics_analysis)
        
        prompt = self._build_impact_assessment_prompt(
            incident, log_analysis, metrics_analysis
        )
        
        try:
            response = await self._call_openai_with_retry(
                prompt,
                system_message="You are an expert SRE assessing incident impact. Provide a concise impact summary in 1-2 sentences covering user impact, business impact, and technical scope."
            )
            return response.strip()
        except Exception as e:
            print(f"❌ OpenAI API failed after retries: {e}, falling back to rule-based assessment")
            return self._mock_impact_assessment(log_analysis, metrics_analysis)
    
    # ==================== PROMPT BUILDERS ====================
    
    def _build_root_cause_prompt(
        self,
        incident: Dict[str, Any],
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any],
        similar_incidents: List[Dict[str, Any]]
    ) -> str:
        """Build prompt for root cause analysis"""
        
        similar_context = ""
        if similar_incidents:
            similar_context = "\n\nSIMILAR PAST INCIDENTS:\n"
            for idx, sim in enumerate(similar_incidents[:3], 1):
                similar_context += f"{idx}. Title: {sim.get('title', 'Unknown')}\n"
                similar_context += f"   Resolution: {sim.get('resolution', 'N/A')}\n"
                similar_context += f"   Root Cause: {sim.get('root_cause', 'N/A')}\n\n"
        
        key_errors = log_analysis.get('key_errors', [])
        patterns = log_analysis.get('patterns', [])
        anomalies = metrics_analysis.get('anomalies', [])
        
        return f"""Analyze this production incident and determine the root cause:

INCIDENT DETAILS:
- Title: {incident.get('title', 'Unknown')}
- Service: {incident.get('service', 'Unknown')}
- Severity: {incident.get('severity', 'Unknown')}
- Description: {incident.get('description', 'N/A')}

LOG ANALYSIS:
- Summary: {log_analysis.get('summary', 'No log data available')}
- Error Rate: {log_analysis.get('error_rate', 0):.1f}%
- Key Errors Found: {', '.join(key_errors[:5]) if key_errors else 'None'}
- Patterns Detected: {', '.join(patterns[:3]) if patterns else 'None'}
- Confidence: {log_analysis.get('confidence', 0):.0%}

METRICS ANALYSIS:
- Summary: {metrics_analysis.get('summary', 'No metrics data available')}
- Anomalies: {', '.join(anomalies[:3]) if anomalies else 'None'}
- Latency Impact: {metrics_analysis.get('latency_increase', 'Unknown')}
- Affected Users: {metrics_analysis.get('affected_users', 'Unknown')}
- Confidence: {metrics_analysis.get('confidence', 0):.0%}
{similar_context}

Based on this evidence, what is the most likely root cause? 

Requirements:
- Provide a clear, technical explanation (2-3 sentences)
- Be specific about the failure mechanism
- Mention contributing factors if relevant
- Focus on the immediate technical cause, not symptoms"""
    
    def _build_fix_recommendation_prompt(
        self,
        incident: Dict[str, Any],
        root_cause: str,
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any],
        similar_incidents: List[Dict[str, Any]]
    ) -> str:
        """Build prompt for fix recommendation"""
        
        similar_fixes = ""
        if similar_incidents:
            similar_fixes = "\n\nSUCCESSFUL PAST FIXES:\n"
            for idx, sim in enumerate(similar_incidents[:3], 1):
                if sim.get('resolution'):
                    similar_fixes += f"{idx}. Fix: {sim.get('resolution')}\n"
                    similar_fixes += f"   Success Rate: {sim.get('success_rate', 0.9)*100:.0f}%\n"
                    similar_fixes += f"   Applied To: {sim.get('service', 'N/A')}\n\n"
        
        return f"""Generate a fix recommendation for this production incident:

INCIDENT INFO:
- Service: {incident.get('service', 'Unknown')}
- Severity: {incident.get('severity', 'Unknown')}
- Title: {incident.get('title', 'Unknown')}

ROOT CAUSE IDENTIFIED:
{root_cause}

SUPPORTING EVIDENCE:
- Log Analysis: {log_analysis.get('summary', 'N/A')}
- Error Rate: {log_analysis.get('error_rate', 0):.1f}%
- Metrics Analysis: {metrics_analysis.get('summary', 'N/A')}
- Anomalies: {', '.join(metrics_analysis.get('anomalies', [])[:3])}
{similar_fixes}

Generate a JSON response with this EXACT structure (no markdown, no code blocks):

{{
  "action": "Brief one-line description of the fix action",
  "details": "Step-by-step technical instructions (use \\n for line breaks)",
  "risk_level": "low|medium|high",
  "estimated_time": "X minutes",
  "confidence": 0.XX,
  "reasoning": "Why this fix will work and any considerations"
}}

Focus on:
1. Safety first - low-risk changes preferred
2. Speed - quick mitigation is valuable
3. Effectiveness - must address root cause
4. Rollback plan - mention if needed for high-risk changes
5. Monitoring - what to watch after applying fix"""
    
    def _build_impact_assessment_prompt(
        self,
        incident: Dict[str, Any],
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any]
    ) -> str:
        """Build prompt for impact assessment"""
        
        return f"""Assess the business and technical impact of this production incident:

INCIDENT:
- Service: {incident.get('service', 'Unknown')}
- Severity: {incident.get('severity', 'Unknown')}
- Title: {incident.get('title', 'Unknown')}

LOG ANALYSIS:
- Error Rate: {log_analysis.get('error_rate', 0):.1f}%
- Key Errors: {', '.join(log_analysis.get('key_errors', [])[:3])}
- Total Errors: {log_analysis.get('total_errors', 0)}

METRICS ANALYSIS:
- Anomalies Detected: {', '.join(metrics_analysis.get('anomalies', [])[:3])}
- Latency Impact: {metrics_analysis.get('latency_increase', 'Unknown')}
- Affected Users: {metrics_analysis.get('affected_users', 'Unknown')}
- Throughput Change: {metrics_analysis.get('throughput_change', 'Unknown')}

Provide a concise impact summary (1-2 sentences) covering:
1. User impact (what users are experiencing)
2. Business impact (revenue, reputation, operations)
3. Technical scope (which systems/services affected)

Be specific with numbers when available. Prioritize critical impacts."""
    
    # ==================== OPENAI API CALL WITH RETRY ====================
    
    async def _call_openai_with_retry(self, prompt: str, system_message: str = "") -> str:
        """
        Call OpenAI GPT-4 API with exponential backoff retry logic
        """
        last_exception = None
        
        for attempt in range(self.max_retries):
            try:
                # Wait for rate limiting
                await self._wait_for_rate_limit()
                
                # Attempt the API call
                response = await self._call_openai(prompt, system_message)
                
                # Success!
                if attempt > 0:
                    print(f"✅ OpenAI API succeeded on retry {attempt + 1}")
                
                return response
                
            except httpx.HTTPStatusError as e:
                last_exception = e
                
                # Handle different error types
                if e.response.status_code == 429:
                    # Rate limit - retry with backoff
                    if attempt < self.max_retries - 1:
                        delay = self._calculate_backoff_delay(attempt)
                        print(f"⏳ Rate limited (attempt {attempt + 1}/{self.max_retries}), "
                              f"retrying in {delay:.1f}s...")
                        await asyncio.sleep(delay)
                        continue
                    else:
                        print(f"❌ Rate limit exceeded after {self.max_retries} attempts")
                        raise
                
                elif e.response.status_code == 401:
                    # Auth error - don't retry
                    print(f"❌ OpenAI API authentication failed. Check your API key.")
                    print(f"   Get your key from: https://platform.openai.com/api-keys")
                    raise
                
                elif e.response.status_code == 402:
                    # Quota exceeded - don't retry
                    print(f"❌ OpenAI API quota exceeded. Check billing: "
                          f"https://platform.openai.com/account/billing")
                    raise
                
                elif e.response.status_code >= 500:
                    # Server error - retry with backoff
                    if attempt < self.max_retries - 1:
                        delay = self._calculate_backoff_delay(attempt)
                        print(f"⚠️  OpenAI server error {e.response.status_code} "
                              f"(attempt {attempt + 1}/{self.max_retries}), "
                              f"retrying in {delay:.1f}s...")
                        await asyncio.sleep(delay)
                        continue
                    else:
                        print(f"❌ Server error after {self.max_retries} attempts")
                        raise
                
                else:
                    # Other HTTP errors - don't retry
                    print(f"❌ OpenAI API error {e.response.status_code}: {e.response.text}")
                    raise
            
            except httpx.TimeoutException as e:
                last_exception = e
                
                # Timeout - retry with backoff
                if attempt < self.max_retries - 1:
                    delay = self._calculate_backoff_delay(attempt)
                    print(f"⏱️  Request timeout (attempt {attempt + 1}/{self.max_retries}), "
                          f"retrying in {delay:.1f}s...")
                    await asyncio.sleep(delay)
                    continue
                else:
                    print(f"❌ Request timed out after {self.max_retries} attempts")
                    raise
            
            except Exception as e:
                # Unexpected error - don't retry
                last_exception = e
                print(f"❌ Unexpected OpenAI API error: {e}")
                raise
        
        # If we get here, all retries failed
        if last_exception:
            raise last_exception
        else:
            raise Exception("All retry attempts failed")
    
    async def _call_openai(self, prompt: str, system_message: str = "") -> str:
        """Call OpenAI GPT-4 API (single attempt, no retry logic)"""
        
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.openai_key}",
                    "Content-Type": "application/json"
                },
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system_message},
                        {"role": "user", "content": prompt}
                    ],
                    "max_tokens": 800,
                    "temperature": 0.3
                }
            )
            response.raise_for_status()
            data = response.json()
            return data["choices"][0]["message"]["content"]
    
    # ==================== MOCK FALLBACKS ====================
    
    def _mock_root_cause_analysis(
        self,
        incident: Dict[str, Any],
        log_analysis: Dict[str, Any]
    ) -> str:
        """Mock root cause analysis based on rules"""
        service = incident.get("service", "unknown").lower()
        title = incident.get("title", "").lower()
        error_rate = log_analysis.get("error_rate", 0)
        
        # Database services
        if any(db in service for db in ["database", "rds", "postgres", "mysql", "mongodb", "dynamodb"]):
            if "connection" in title or "pool" in title:
                return f"Database connection pool exhaustion due to spike in concurrent requests. Current connection limit insufficient for peak load, causing {error_rate:.1f}% of requests to fail with connection timeout errors."
            elif "slow" in title or "timeout" in title:
                return f"Database query performance degradation caused by missing indexes or lock contention. Long-running queries blocking other operations, resulting in cascading timeouts across dependent services."
            else:
                return f"Database service degradation detected with {error_rate:.1f}% error rate. Investigation indicates resource constraints or configuration issues requiring immediate attention."
        
        # API/Gateway services
        elif any(api in service for api in ["api", "gateway", "proxy", "load-balancer"]):
            if "cpu" in title or "high" in title:
                return f"High CPU utilization in API Gateway caused by traffic spike without autoscaling enabled. Current instance capacity at 95%+, causing request queuing and {error_rate:.1f}% of requests timing out."
            elif "memory" in title or "oom" in title:
                return f"Memory leak in API Gateway instances causing out-of-memory errors. Memory usage growing steadily, forcing container restarts and dropping {error_rate:.1f}% of in-flight requests."
            else:
                return f"API Gateway experiencing elevated error rates ({error_rate:.1f}%) due to backend service dependencies or resource constraints."
        
        # Generic fallback
        else:
            return f"Service {service} experiencing degraded performance with {error_rate:.1f}% error rate. Root cause analysis indicates resource constraints, dependency failures, or configuration issues requiring immediate investigation."
    
    def _mock_fix_recommendation(
        self,
        incident: Dict[str, Any],
        similar_incidents: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Mock fix recommendation based on rules"""
        
        # Check for similar incident solutions first
        if similar_incidents:
            for similar in similar_incidents:
                if similar.get("resolution"):
                    return {
                        "action": similar["resolution"],
                        "details": f"Proven solution from past incident (ID: {similar.get('id')})\n\nThis fix has a {similar.get('success_rate', 0.9)*100:.0f}% success rate based on historical data.",
                        "risk_level": "low",
                        "estimated_time": "5-8 min",
                        "confidence": min(0.95, similar.get('success_rate', 0.9) + 0.05),
                        "reasoning": f"This approach successfully resolved a similar incident affecting {similar.get('service', 'the same service')}."
                    }
        
        service = incident.get("service", "").lower()
        title = incident.get("title", "").lower()
        
        # Database fixes
        if any(db in service for db in ["database", "rds", "postgres", "mysql", "dynamodb"]):
            if "connection" in title:
                return {
                    "action": "Increased max_connections from 100 to 150",
                    "details": "1. Increase max_connections parameter from 100 to 150\n2. Enable connection pooling if not already active\n3. Configure pool_mode=transaction\n4. Set pool_size to 25 per worker\n5. Monitor connection usage\n6. Set alert at 80% pool utilization",
                    "risk_level": "low",
                    "estimated_time": "8 min",
                    "confidence": 0.91,
                    "reasoning": "Connection pool exhaustion is a well-documented database issue with proven solutions."
                }
        
        # API/Gateway fixes
        elif any(api in service for api in ["api", "gateway", "proxy"]):
            if "cpu" in title:
                return {
                    "action": "Enable horizontal autoscaling and add capacity immediately",
                    "details": "1. Add 2 additional API Gateway instances\n2. Configure CPU-based autoscaling (target: 70%)\n3. Set min instances to 3, max to 10\n4. Update load balancer health checks\n5. Enable slow start mode\n6. Monitor for 15 minutes",
                    "risk_level": "low",
                    "estimated_time": "5 min",
                    "confidence": 0.94,
                    "reasoning": "Horizontal scaling is the safest solution for CPU-bound services."
                }
        
        # Generic fallback
        return {
            "action": f"Restart {incident.get('service', 'service')} with increased resources",
            "details": "1. Perform rolling restart\n2. Increase memory by 50%\n3. Increase CPU by 50%\n4. Monitor error rates for 10 minutes\n5. Rollback if no improvement",
            "risk_level": "medium",
            "estimated_time": "15 min",
            "confidence": 0.75,
            "reasoning": "Resource increase addresses multiple common issues including memory leaks and capacity constraints."
        }
    
    def _mock_impact_assessment(
        self,
        log_analysis: Dict[str, Any],
        metrics_analysis: Dict[str, Any]
    ) -> str:
        """Mock impact assessment based on available data"""
        
        impact_factors = []
        
        error_rate = log_analysis.get("error_rate", 0)
        if error_rate > 10:
            impact_factors.append(f"Critical: {error_rate:.1f}% error rate causing widespread transaction failures")
        elif error_rate > 5:
            impact_factors.append(f"High: {error_rate:.1f}% error rate affecting user operations")
        elif error_rate > 1:
            impact_factors.append(f"Moderate: {error_rate:.1f}% error rate impacting service reliability")
        
        latency = metrics_analysis.get("latency_increase")
        if latency:
            impact_factors.append(f"Response time degraded by {latency}")
        
        affected_users = metrics_analysis.get("affected_users")
        if affected_users:
            impact_factors.append(f"~{affected_users} users experiencing degraded service")
        
        if not impact_factors:
            return "Service performance degradation detected. Users may experience intermittent issues."
        
        return " • ".join(impact_factors)


# Create singleton instance
llm_service = LLMService()