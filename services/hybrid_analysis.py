#!/usr/bin/env python3
"""
Hybrid Analysis Service - Combines Semgrep (deterministic) with LLM (probabilistic).
Implements signal deduplication and intelligent vulnerability triage.
"""

import os
import json
import asyncio
import httpx
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
from dataclasses import dataclass

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Hybrid Analysis Service", version="1.0.0")

# Service endpoints
SEMGREP_SERVICE = os.getenv("SEMGREP_SERVICE", "http://localhost:8002")
ANALYSIS_SERVICE = os.getenv("ANALYSIS_SERVICE", "http://localhost:8005")
KG_SERVICE = os.getenv("KG_SERVICE", "http://localhost:8003")
RISK_SCORING_SERVICE = os.getenv("RISK_SCORING_SERVICE", "http://localhost:8007")
POLICY_ENGINE_SERVICE = os.getenv("POLICY_ENGINE_SERVICE", "http://localhost:8008")

class HybridFinding(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    confidence: float
    file_path: str
    line: int
    recommendation: str
    sources: List[str]  # ["semgrep", "llm", "reachability"]
    metadata: Dict[str, Any] = {}
    cwe: Optional[str] = None
    risk_score: Optional[float] = None
    policy_action: Optional[str] = None  # "BLOCK", "WARN", "NOTIFY_ONLY", "IGNORE"

class HybridAnalysisRequest(BaseModel):
    file_paths: List[str]
    diff_content: Optional[str] = None
    languages: List[str] = ["python", "typescript"]
    enable_llm: bool = True
    enable_reachability: bool = True
    confidence_threshold: float = 0.3

class HybridAnalysisResponse(BaseModel):
    findings: List[HybridFinding]
    analysis_time: float
    semgrep_findings: int
    llm_findings: int
    reachability_upgrades: int
    risk_scored: int
    policy_applied: int
    deduplication_count: int
    success: bool
    error: Optional[str] = None

@dataclass
class RawFinding:
    source: str  # "semgrep" or "llm"
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: float
    file_path: str
    line: int
    recommendation: str
    metadata: Dict[str, Any]
    cwe: Optional[str] = None

class HybridAnalyzer:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
    
    async def analyze(self, request: HybridAnalysisRequest) -> HybridAnalysisResponse:
        """Perform hybrid analysis combining multiple sources."""
        start_time = datetime.now()
        
        try:
            # Step 1: Run Semgrep scan (fast, deterministic)
            semgrep_findings = await self.run_semgrep(request)
            
            # Step 2: Run LLM analysis on Semgrep findings + diff
            llm_findings = []
            if request.enable_llm:
                llm_findings = await self.run_llm_analysis(request, semgrep_findings)
            
            # Step 3: Merge and deduplicate findings
            merged_findings = self.merge_findings(semgrep_findings, llm_findings)
            
            # Step 4: Apply advanced risk scoring
            if merged_findings:
                merged_findings = await self.apply_risk_scoring(merged_findings, request)
            
            # Step 5: Apply policy engine decisions
            if merged_findings:
                merged_findings = await self.apply_policy_engine(merged_findings, request)
            
            # Step 6: Apply reachability analysis
            if request.enable_reachability:
                merged_findings = await self.apply_reachability_analysis(merged_findings)
            
            # Step 7: Filter by confidence threshold
            final_findings = [
                f for f in merged_findings 
                if f.confidence >= request.confidence_threshold
            ]
            
            analysis_time = (datetime.now() - start_time).total_seconds()
            
            return HybridAnalysisResponse(
                findings=final_findings,
                analysis_time=analysis_time,
                semgrep_findings=len(semgrep_findings),
                llm_findings=len(llm_findings),
                reachability_upgrades=self.count_reachability_upgrades(merged_findings),
                risk_scored=self.count_risk_scored(merged_findings),
                policy_applied=self.count_policy_applied(merged_findings),
                deduplication_count=len(semgrep_findings) + len(llm_findings) - len(merged_findings),
                success=True
            )
        
        except Exception as e:
            return HybridAnalysisResponse(
                findings=[],
                analysis_time=(datetime.now() - start_time).total_seconds(),
                semgrep_findings=0,
                llm_findings=0,
                reachability_upgrades=0,
                risk_scored=0,
                policy_applied=0,
                deduplication_count=0,
                success=False,
                error=str(e)
            )
    
    async def run_semgrep(self, request: HybridAnalysisRequest) -> List[RawFinding]:
        """Run Semgrep scan and convert findings."""
        try:
            response = await self.client.post(
                f"{SEMGREP_SERVICE}/scan",
                json={
                    "file_paths": request.file_paths,
                    "languages": request.languages
                }
            )
            response.raise_for_status()
            
            data = response.json()
            findings = []
            
            for finding in data.get("findings", []):
                findings.append(RawFinding(
                    source="semgrep",
                    rule_id=finding["rule_id"],
                    title=finding["message"],
                    description=finding["message"],
                    severity=self.normalize_severity(finding["severity"]),
                    confidence=0.8,  # High confidence for deterministic rules
                    file_path=finding["file_path"],
                    line=finding["line"],
                    recommendation=self.get_semgrep_recommendation(finding),
                    metadata=finding.get("metadata", {}),
                    cwe=finding.get("metadata", {}).get("cwe")
                ))
            
            return findings
        
        except Exception as e:
            print(f"Semgrep scan failed: {e}")
            return []
    
    async def run_llm_analysis(self, request: HybridAnalysisRequest, semgrep_findings: List[RawFinding]) -> List[RawFinding]:
        """Run LLM analysis on code changes and Semgrep findings."""
        try:
            # Prepare context for LLM
            context = {
                "file_paths": request.file_paths,
                "semgrep_findings": [
                    {
                        "rule_id": f.rule_id,
                        "message": f.title,
                        "file_path": f.file_path,
                        "line": f.line,
                        "severity": f.severity
                    }
                    for f in semgrep_findings
                ]
            }
            
            if request.diff_content:
                context["diff"] = request.diff_content
            
            response = await self.client.post(
                f"{ANALYSIS_SERVICE}/analyze",
                json={
                    "diff": {
                        "file_path": request.file_paths[0] if request.file_paths else "",
                        "diff": request.diff_content or "",
                        "language": request.languages[0] if request.languages else "python"
                    },
                    "ast_context": {
                        "functions": [],
                        "imports": [],
                        "routes": []
                    },
                    "semgrep_findings": context["semgrep_findings"]
                }
            )
            response.raise_for_status()
            
            data = response.json()
            findings = []
            
            for finding in data.get("findings", []):
                findings.append(RawFinding(
                    source="llm",
                    rule_id=finding.get("id", "llm-generated"),
                    title=finding["title"],
                    description=finding["description"],
                    severity=finding["severity"],
                    confidence=finding.get("confidence", 0.7),
                    file_path=finding["file_path"],
                    line=finding["line"],
                    recommendation=finding["recommendation"],
                    metadata={"llm_generated": True},
                    cwe=finding.get("cwe")
                ))
            
            return findings
        
        except Exception as e:
            print(f"LLM analysis failed: {e}")
            return []
    
    def merge_findings(self, semgrep_findings: List[RawFinding], llm_findings: List[RawFinding]) -> List[HybridFinding]:
        """Merge and deduplicate findings from multiple sources."""
        merged = {}
        
        # Add Semgrep findings first
        for finding in semgrep_findings:
            key = self.get_finding_key(finding)
            merged[key] = HybridFinding(
                id=f"hybrid-{datetime.now().strftime('%Y%m%d')}-{len(merged)+1:03d}",
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                confidence=finding.confidence,
                file_path=finding.file_path,
                line=finding.line,
                recommendation=finding.recommendation,
                sources=["semgrep"],
                metadata=finding.metadata,
                cwe=finding.cwe
            )
        
        # Merge LLM findings
        for finding in llm_findings:
            key = self.get_finding_key(finding)
            
            if key in merged:
                # Merge with existing finding
                existing = merged[key]
                existing.sources.append("llm")
                
                # Boost confidence if multiple sources agree
                existing.confidence = min(1.0, existing.confidence + 0.1)
                
                # Use higher severity
                if self.compare_severity(finding.severity, existing.severity) > 0:
                    existing.severity = finding.severity
                
                # Merge metadata
                existing.metadata.update(finding.metadata)
                
                # Use LLM recommendation if available (usually more detailed)
                if finding.recommendation:
                    existing.recommendation = finding.recommendation
            else:
                # Add new finding
                merged[key] = HybridFinding(
                    id=f"hybrid-{datetime.now().strftime('%Y%m%d')}-{len(merged)+1:03d}",
                    title=finding.title,
                    description=finding.description,
                    severity=finding.severity,
                    confidence=finding.confidence,
                    file_path=finding.file_path,
                    line=finding.line,
                    recommendation=finding.recommendation,
                    sources=["llm"],
                    metadata=finding.metadata,
                    cwe=finding.cwe
                )
        
        return list(merged.values())
    
    async def apply_reachability_analysis(self, findings: List[HybridFinding]) -> List[HybridFinding]:
        """Apply reachability analysis to upgrade severity based on API exposure."""
        try:
            for finding in findings:
                # Check if the vulnerable function is reachable from API routes
                function_id = self.extract_function_id(finding)
                if function_id:
                    response = await self.client.get(
                        f"{KG_SERVICE}/functions/{function_id}/routes"
                    )
                    
                    if response.status_code == 200:
                        routes = response.json()
                        if routes:  # Function is reachable from API
                            # Upgrade severity
                            finding.severity = self.upgrade_severity_for_api(finding.severity)
                            finding.confidence = min(1.0, finding.confidence + 0.2)
                            finding.sources.append("reachability")
                            finding.metadata["api_routes"] = [route["id"] for route in routes]
                            finding.metadata["exposed_via_api"] = True
        
        except Exception as e:
            print(f"Reachability analysis failed: {e}")
        
        return findings
    
    def get_finding_key(self, finding: RawFinding) -> str:
        """Generate a unique key for deduplication."""
        return f"{finding.file_path}:{finding.line}:{finding.rule_id}"
    
    def normalize_severity(self, severity: str) -> str:
        """Normalize severity values."""
        severity_map = {
            "ERROR": "critical",
            "WARNING": "high", 
            "INFO": "medium",
            "STYLE": "low"
        }
        return severity_map.get(severity.upper(), "medium")
    
    def get_semgrep_recommendation(self, finding: Dict[str, Any]) -> str:
        """Generate recommendation based on Semgrep rule."""
        rule_id = finding.get("rule_id", "")
        
        recommendations = {
            "hardcoded-openai-keys": "Store API keys in environment variables or a secure secrets management system.",
            "missing-llm-input-sanitization": "Validate and sanitize all user input before passing to LLM APIs.",
            "over-permissive-cors-in-dev": "Restrict CORS to specific origins in production environments.",
            "insecure-shell-execution": "Avoid shell=True with user input. Use parameterized commands or proper sanitization.",
            "sql-injection-string-format": "Use parameterized queries or ORM methods instead of string formatting."
        }
        
        return recommendations.get(rule_id, "Review and fix the identified security issue.")
    
    def compare_severity(self, sev1: str, sev2: str) -> int:
        """Compare severity levels. Returns 1 if sev1 > sev2, -1 if sev1 < sev2, 0 if equal."""
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        val1 = severity_order.get(sev1.lower(), 2)
        val2 = severity_order.get(sev2.lower(), 2)
        
        if val1 > val2:
            return 1
        elif val1 < val2:
            return -1
        else:
            return 0
    
    def upgrade_severity_for_api(self, severity: str) -> str:
        """Upgrade severity for vulnerabilities exposed via API."""
        upgrade_map = {
            "low": "medium",
            "medium": "high",
            "high": "critical",
            "critical": "critical"
        }
        return upgrade_map.get(severity.lower(), severity)
    
    def extract_function_id(self, finding: HybridFinding) -> Optional[str]:
        """Extract function ID from finding metadata."""
        # Try to get function name from metadata or title
        if "function_name" in finding.metadata:
            return f"{finding.file_path}:{finding.metadata['function_name']}"
        
        # Simple heuristic: extract function name from title
        import re
        match = re.search(r'function\s+(\w+)', finding.title.lower())
        if match:
            return f"{finding.file_path}:{match.group(1)}"
        
        return None
    
    def count_risk_scored(self, findings: List[HybridFinding]) -> int:
        """Count how many findings were risk scored."""
        return sum(1 for f in findings if f.risk_score is not None)
    
    def count_policy_applied(self, findings: List[HybridFinding]) -> int:
        """Count how many findings had policy decisions applied."""
        return sum(1 for f in findings if f.policy_action is not None)
    
    async def apply_risk_scoring(self, findings: List[HybridFinding], request: HybridAnalysisRequest) -> List[HybridFinding]:
        """Apply advanced risk scoring to findings."""
        try:
            for finding in findings:
                # Call risk scoring service
                response = await self.client.post(
                    f"{RISK_SCORING_SERVICE}/score",
                    json={
                        "finding": {
                            "title": finding.title,
                            "description": finding.description,
                            "severity": finding.severity,
                            "sources": finding.sources
                        },
                        "file_path": finding.file_path,
                        "repository_context": {
                            "name": "test-repo",
                            "environment": "development"
                        }
                    }
                )
                
                if response.status_code == 200:
                    result = response.json()
                    if result.get("success"):
                        risk_data = result.get("risk_score", {})
                        finding.risk_score = risk_data.get("overall_score", 0.0)
                        finding.confidence = max(finding.confidence, risk_data.get("factors", {}).get("confidence", finding.confidence))
                        
                        # Update severity based on risk level
                        risk_level = risk_data.get("risk_level", finding.severity)
                        if risk_level != finding.severity:
                            finding.severity = risk_level
                        
                        # Add exploit command if available
                        exploit_cmd = risk_data.get("exploit_command")
                        if exploit_cmd:
                            finding.metadata["exploit_command"] = exploit_cmd
        
        except Exception as e:
            print(f"Error applying risk scoring: {e}")
        
        return findings
    
    async def apply_policy_engine(self, findings: List[HybridFinding], request: HybridAnalysisRequest) -> List[HybridFinding]:
        """Apply policy engine decisions to findings."""
        try:
            for finding in findings:
                # Call policy engine service
                response = await self.client.post(
                    f"{POLICY_ENGINE_SERVICE}/evaluate",
                    json={
                        "finding": {
                            "title": finding.title,
                            "description": finding.description,
                            "severity": finding.severity,
                            "sources": finding.sources
                        },
                        "risk_score": {
                            "risk_score": {
                                "overall_score": finding.risk_score or 0.0,
                                "risk_level": finding.severity,
                                "factors": {
                                    "confidence": finding.confidence,
                                    "reachability": 0.5,  # Would be calculated from KG
                                    "sensitivity": 0.3   # Would be calculated from content
                                }
                            }
                        },
                        "file_path": finding.file_path,
                        "repository_context": {
                            "name": "test-repo"
                        }
                    }
                )
                
                if response.status_code == 200:
                    result = response.json()
                    if result.get("success"):
                        finding.policy_action = result.get("final_action", "NOTIFY_ONLY")
                        
                        # Add policy reasoning to metadata
                        finding.metadata["policy_reasoning"] = result.get("reasoning", "")
                        finding.metadata["applied_rules"] = len(result.get("applied_rules", []))
        
        except Exception as e:
            print(f"Error applying policy engine: {e}")
        
        return findings
    
    def count_reachability_upgrades(self, findings: List[HybridFinding]) -> int:
        """Count how many findings were upgraded by reachability analysis."""
        return sum(1 for f in findings if "reachability" in f.sources)

analyzer = HybridAnalyzer()

@app.post("/analyze", response_model=HybridAnalysisResponse)
async def hybrid_analyze(request: HybridAnalysisRequest):
    """Perform hybrid security analysis."""
    return await analyzer.analyze(request)

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    async with httpx.AsyncClient() as client:
        services = {
            "semgrep": SEMGREP_SERVICE,
            "analysis": ANALYSIS_SERVICE,
            "knowledge_graph": KG_SERVICE,
            "risk_scoring": RISK_SCORING_SERVICE,
            "policy_engine": POLICY_ENGINE_SERVICE
        }
        
        status = {}
        for name, url in services.items():
            try:
                response = await client.get(f"{url}/health", timeout=5)
                status[name] = "healthy" if response.status_code == 200 else "unhealthy"
            except:
                status[name] = "unreachable"
        
        all_healthy = all(s == "healthy" for s in status.values())
        
        return {
            "status": "healthy" if all_healthy else "degraded",
            "service": "hybrid-analysis",
            "dependencies": status
        }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8004)
