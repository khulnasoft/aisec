#!/usr/bin/env python3
"""
Advanced Risk Scoring Service - Business-Aware Risk Assessment.
Implements the Risk Formula: Score = (Confidence × Severity) × (Reachability + Sensitivity)
"""

import os
import json
import re
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Risk Scoring Service", version="3.0.0")

# Service endpoints
KG_SERVICE = os.getenv("KG_SERVICE", "http://localhost:8003")
LLM_SERVICE = os.getenv("LLM_SERVICE", "http://localhost:8005")

class DataSensitivity(Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

class RiskFactors(BaseModel):
    confidence: float  # 0.0-1.0
    severity: float   # 1-10 (low=1, critical=10)
    reachability: float  # 0.0-1.0 (0=internal, 1=public_api)
    sensitivity: float   # 0.0-1.0 (0=public_data, 1=restricted_data)
    exploitability: float  # 0.0-1.0 (how easy to exploit)
    business_impact: float # 0.0-1.0 (business criticality)

class RiskScore(BaseModel):
    overall_score: float  # 0-100
    risk_level: str       # "low", "medium", "high", "critical"
    factors: RiskFactors
    reasoning: str
    exploit_command: Optional[str] = None
    recommendation: str

class SensitiveDataPattern(BaseModel):
    pattern: str
    sensitivity: DataSensitivity
    description: str
    keywords: List[str]

class RiskScoringRequest(BaseModel):
    finding: Dict[str, Any]
    file_path: str
    function_name: Optional[str] = None
    repository_context: Dict[str, Any] = {}

class RiskScoringResponse(BaseModel):
    risk_score: RiskScore
    analysis_time: float
    success: bool
    error: Optional[str] = None

# Sensitive data patterns for automatic detection
SENSITIVE_PATTERNS = [
    {
        "pattern": r"(?i)(password|passwd|pwd)",
        "sensitivity": DataSensitivity.RESTRICTED,
        "description": "Password/credential data",
        "keywords": ["password", "passwd", "pwd", "credential", "secret"]
    },
    {
        "pattern": r"(?i)(ssn|social_security)",
        "sensitivity": DataSensitivity.RESTRICTED,
        "description": "Social Security Number",
        "keywords": ["ssn", "social_security", "tax_id"]
    },
    {
        "pattern": r"(?i)(credit_card|cc_number|card_number)",
        "sensitivity": DataSensitivity.RESTRICTED,
        "description": "Credit card information",
        "keywords": ["credit_card", "cc_number", "card_number", "payment_method"]
    },
    {
        "pattern": r"(?i)(email|email_address)",
        "sensitivity": DataSensitivity.CONFIDENTIAL,
        "description": "Email address",
        "keywords": ["email", "email_address", "contact_email"]
    },
    {
        "pattern": r"(?i)(phone|phone_number|mobile)",
        "sensitivity": DataSensitivity.CONFIDENTIAL,
        "description": "Phone number",
        "keywords": ["phone", "phone_number", "mobile", "contact_phone"]
    },
    {
        "pattern": r"(?i)(stripe|paypal|payment|billing)",
        "sensitivity": DataSensitivity.RESTRICTED,
        "description": "Payment/financial data",
        "keywords": ["stripe", "paypal", "payment", "billing", "transaction", "invoice"]
    },
    {
        "pattern": r"(?i)(api_key|secret_key|access_token)",
        "sensitivity": DataSensitivity.RESTRICTED,
        "description": "API keys and tokens",
        "keywords": ["api_key", "secret_key", "access_token", "auth_token"]
    },
    {
        "pattern": r"(?i)(medical|health|patient)",
        "sensitivity": DataSensitivity.RESTRICTED,
        "description": "Medical/health data",
        "keywords": ["medical", "health", "patient", "diagnosis", "treatment"]
    }
]

class RiskScoringEngine:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
    
    async def calculate_risk_score(self, request: RiskScoringRequest) -> RiskScore:
        """Calculate comprehensive risk score for a finding."""
        start_time = datetime.now()
        
        # Extract base factors
        confidence = self.extract_confidence(request.finding)
        severity = self.extract_severity(request.finding)
        
        # Calculate contextual factors
        reachability = await self.calculate_reachability(request)
        sensitivity = await self.calculate_sensitivity(request)
        exploitability = await self.calculate_exploitability(request)
        business_impact = await self.calculate_business_impact(request)
        
        # Build risk factors
        factors = RiskFactors(
            confidence=confidence,
            severity=severity,
            reachability=reachability,
            sensitivity=sensitivity,
            exploitability=exploitability,
            business_impact=business_impact
        )
        
        # Apply risk formula
        base_score = (confidence * severity) * (reachability + sensitivity)
        
        # Apply modifiers
        final_score = base_score * (1.0 + exploitability) * (1.0 + business_impact)
        overall_score = min(100.0, final_score * 10)  # Scale to 0-100
        
        # Determine risk level
        risk_level = self.determine_risk_level(overall_score)
        
        # Generate reasoning
        reasoning = self.generate_reasoning(factors, overall_score, request)
        
        # Generate exploit command if high risk
        exploit_command = None
        if overall_score > 70:
            exploit_command = await self.generate_exploit_command(request)
        
        # Generate recommendation
        recommendation = self.generate_recommendation(risk_level, factors, request)
        
        return RiskScore(
            overall_score=overall_score,
            risk_level=risk_level,
            factors=factors,
            reasoning=reasoning,
            exploit_command=exploit_command,
            recommendation=recommendation
        )
    
    def extract_confidence(self, finding: Dict[str, Any]) -> float:
        """Extract confidence from finding sources."""
        sources = finding.get("sources", [])
        
        # Base confidence from sources
        if "semgrep" in sources and "llm" in sources:
            base_confidence = 0.9  # Both agree
        elif "llm" in sources:
            base_confidence = 0.7  # LLM only
        elif "semgrep" in sources:
            base_confidence = 0.8  # Deterministic rule
        else:
            base_confidence = 0.5  # Unknown source
        
        # Apply self-critique boost if available
        if finding.get("metadata", {}).get("self_critique_passed"):
            base_confidence = min(1.0, base_confidence + 0.1)
        
        return base_confidence
    
    def extract_severity(self, finding: Dict[str, Any]) -> float:
        """Extract numeric severity from finding."""
        severity_str = finding.get("severity", "medium").lower()
        
        severity_map = {
            "low": 2.0,
            "medium": 5.0,
            "high": 8.0,
            "critical": 10.0
        }
        
        return severity_map.get(severity_str, 5.0)
    
    async def calculate_reachability(self, request: RiskScoringRequest) -> float:
        """Calculate reachability based on API exposure."""
        try:
            # Check if function is reachable from public API routes
            if request.function_name:
                function_id = f"{request.file_path}:{request.function_name}"
                
                async with self.client as client:
                    response = await client.get(
                        f"{KG_SERVICE}/functions/{function_id}/routes"
                    )
                    
                    if response.status_code == 200:
                        routes = response.json()
                        if routes:
                            # Multiple routes = higher reachability
                            return min(1.0, len(routes) * 0.3)
            
            # Check file patterns for API exposure
            api_patterns = [
                r"(?i)(routes|api|endpoint|handler)",
                r"(?i)(app\.|router\.|@app\.)",
                r"(?i)(get|post|put|delete|patch)\("
            ]
            
            with open(request.file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                
            for pattern in api_patterns:
                if re.search(pattern, content):
                    return 0.7  # Likely API-related
            
            return 0.1  # Low reachability
            
        except Exception as e:
            print(f"Error calculating reachability: {e}")
            return 0.3  # Default medium
    
    async def calculate_sensitivity(self, request: RiskScoringRequest) -> float:
        """Calculate data sensitivity based on content analysis."""
        try:
            # Analyze file content for sensitive data patterns
            with open(request.file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            max_sensitivity = 0.0
            
            for pattern_info in SENSITIVE_PATTERNS:
                if re.search(pattern_info["pattern"], content):
                    sensitivity_value = self.sensitivity_to_float(pattern_info["sensitivity"])
                    max_sensitivity = max(max_sensitivity, sensitivity_value)
            
            # Check function name and variables
            if request.function_name:
                func_content = self.extract_function_content(content, request.function_name)
                for pattern_info in SENSITIVE_PATTERNS:
                    for keyword in pattern_info["keywords"]:
                        if keyword.lower() in func_content.lower():
                            sensitivity_value = self.sensitivity_to_float(pattern_info["sensitivity"])
                            max_sensitivity = max(max_sensitivity, sensitivity_value)
            
            return max_sensitivity
            
        except Exception as e:
            print(f"Error calculating sensitivity: {e}")
            return 0.2  # Default low sensitivity
    
    async def calculate_exploitability(self, request: RiskScoringRequest) -> float:
        """Calculate how easily the vulnerability can be exploited."""
        try:
            # Use LLM to assess exploitability
            finding_desc = request.finding.get("description", "")
            file_content = ""
            
            try:
                with open(request.file_path, 'r', encoding='utf-8') as f:
                    file_content = f.read()[:2000]  # Limit content
            except:
                pass
            
            prompt = f"""
            Assess the exploitability of this security vulnerability on a scale of 0.0 to 1.0:
            
            Finding: {finding_desc}
            File: {request.file_path}
            Code Context: {file_content[:1000]}
            
            Consider:
            - Does this require authentication to exploit?
            - Is user input directly involved?
            - Is this a complex multi-step attack?
            - Can this be exploited with a simple HTTP request?
            
            Return only a number between 0.0 and 1.0:
            """
            
            async with self.client as client:
                response = await client.post(
                    f"{LLM_SERVICE}/analyze",
                    json={
                        "code_diff": prompt,
                        "file_path": request.file_path,
                        "language": "python",
                        "context": {"functions": [], "imports": [], "routes": []}
                    }
                )
                
                if response.status_code == 200:
                    # Extract number from LLM response
                    result = response.json()
                    analysis = result.get("analysis", {})
                    # This is simplified - in reality, we'd parse the LLM response better
                    return 0.6  # Default medium exploitability
            
        except Exception as e:
            print(f"Error calculating exploitability: {e}")
        
        return 0.5  # Default medium
    
    async def calculate_business_impact(self, request: RiskScoringRequest) -> float:
        """Calculate business impact based on repository context."""
        repo_name = request.repository_context.get("name", "")
        
        # High impact for critical systems
        critical_patterns = [
            "payment", "billing", "auth", "user", "admin",
            "production", "main", "core", "api"
        ]
        
        impact = 0.3  # Default medium impact
        
        for pattern in critical_patterns:
            if pattern.lower() in repo_name.lower():
                impact = max(impact, 0.7)
        
        # Check if this is a production repository
        if request.repository_context.get("environment") == "production":
            impact = max(impact, 0.8)
        
        return impact
    
    def sensitivity_to_float(self, sensitivity: DataSensitivity) -> float:
        """Convert sensitivity enum to float value."""
        mapping = {
            DataSensitivity.PUBLIC: 0.0,
            DataSensitivity.INTERNAL: 0.3,
            DataSensitivity.CONFIDENTIAL: 0.7,
            DataSensitivity.RESTRICTED: 1.0
        }
        return mapping.get(sensitivity, 0.3)
    
    def determine_risk_level(self, score: float) -> str:
        """Determine risk level from score."""
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        else:
            return "low"
    
    def generate_reasoning(self, factors: RiskFactors, score: float, request: RiskScoringRequest) -> str:
        """Generate human-readable reasoning for the risk score."""
        reasoning_parts = []
        
        # Confidence reasoning
        if factors.confidence >= 0.8:
            reasoning_parts.append("High confidence due to multiple source agreement")
        elif factors.confidence >= 0.6:
            reasoning_parts.append("Moderate confidence from single source")
        else:
            reasoning_parts.append("Low confidence - requires manual review")
        
        # Reachability reasoning
        if factors.reachability >= 0.7:
            reasoning_parts.append("Directly exposed via public API routes")
        elif factors.reachability >= 0.3:
            reasoning_parts.append("Potentially reachable from external systems")
        else:
            reasoning_parts.append("Internal function with limited exposure")
        
        # Sensitivity reasoning
        if factors.sensitivity >= 0.8:
            reasoning_parts.append("Handles restricted/sensitive data")
        elif factors.sensitivity >= 0.5:
            reasoning_parts.append("Processes confidential information")
        else:
            reasoning_parts.append("Limited data sensitivity impact")
        
        # Overall assessment
        if score >= 80:
            reasoning_parts.append("CRITICAL: Immediate action required")
        elif score >= 60:
            reasoning_parts.append("HIGH: Address before production deployment")
        
        return " | ".join(reasoning_parts)
    
    async def generate_exploit_command(self, request: RiskScoringRequest) -> Optional[str]:
        """Generate a sample exploit command if applicable."""
        try:
            finding_desc = request.finding.get("description", "")
            
            # Generate different exploit types based on vulnerability
            if "idor" in finding_desc.lower() or "authorization" in finding_desc.lower():
                return f"curl -X GET 'http://localhost:8000/api/users/123' -H 'Authorization: Bearer ATTACKER_TOKEN'"
            
            elif "sql injection" in finding_desc.lower():
                return f"curl -X POST 'http://localhost:8000/api/search' -d '{{\"query\": \"admin'; DROP TABLE users; --\"}}'"
            
            elif "command injection" in finding_desc.lower():
                return f"curl -X POST 'http://localhost:8000/api/execute' -d '{{\"command\": \"cat /etc/passwd\"}}'"
            
            else:
                return "# Exploit requires manual analysis of the specific vulnerability"
        
        except Exception as e:
            print(f"Error generating exploit command: {e}")
            return None
    
    def generate_recommendation(self, risk_level: str, factors: RiskFactors, request: RiskScoringRequest) -> str:
        """Generate actionable recommendation based on risk level."""
        if risk_level == "critical":
            return "BLOCK: This vulnerability poses immediate risk to sensitive data. Fix before any deployment."
        elif risk_level == "high":
            return "BLOCK: High-risk vulnerability that could impact production systems. Address immediately."
        elif risk_level == "medium":
            return "WARN: Address this vulnerability in the next sprint. Monitor for exploitation."
        else:
            return "INFO: Low-risk finding. Consider fixing during regular maintenance."
    
    def extract_function_content(self, content: str, function_name: str) -> str:
        """Extract content of a specific function."""
        # Simple regex-based extraction - would be enhanced with real AST parsing
        pattern = rf"def\s+{re.escape(function_name)}\s*\([^)]*\)\s*:(.*?)(?=\ndef|\Z)"
        match = re.search(pattern, content, re.DOTALL)
        
        if match:
            return match.group(1)
        
        return ""

# Initialize scoring engine
scoring_engine = RiskScoringEngine()

@app.post("/score", response_model=RiskScoringResponse)
async def score_finding(request: RiskScoringRequest):
    """Calculate risk score for a security finding."""
    start_time = datetime.now()
    
    try:
        risk_score = await scoring_engine.calculate_risk_score(request)
        
        analysis_time = (datetime.now() - start_time).total_seconds()
        
        return RiskScoringResponse(
            risk_score=risk_score,
            analysis_time=analysis_time,
            success=True
        )
    
    except Exception as e:
        return RiskScoringResponse(
            risk_score=RiskScore(
                overall_score=0.0,
                risk_level="low",
                factors=RiskFactors(
                    confidence=0.0, severity=0.0, reachability=0.0,
                    sensitivity=0.0, exploitability=0.0, business_impact=0.0
                ),
                reasoning="Scoring failed",
                recommendation="Manual review required"
            ),
            analysis_time=(datetime.now() - start_time).total_seconds(),
            success=False,
            error=str(e)
        )

@app.get("/patterns", response_model=List[Dict[str, Any]])
async def get_sensitive_patterns():
    """Get all sensitive data patterns."""
    return [
        {
            "pattern": p["pattern"],
            "sensitivity": p["sensitivity"].value,
            "description": p["description"],
            "keywords": p["keywords"]
        }
        for p in SENSITIVE_PATTERNS
    ]

@app.post("/scan-database-schema")
async def scan_database_schema(schema_content: str):
    """Scan database schema for sensitive tables."""
    sensitive_tables = []
    
    for pattern_info in SENSITIVE_PATTERNS:
        for keyword in pattern_info["keywords"]:
            if keyword.lower() in schema_content.lower():
                sensitive_tables.append({
                    "table_type": keyword,
                    "sensitivity": pattern_info["sensitivity"].value,
                    "description": pattern_info["description"]
                })
    
    return {"sensitive_tables": sensitive_tables}

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "risk-scoring",
        "patterns_loaded": len(SENSITIVE_PATTERNS)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8007)
