#!/usr/bin/env python3
"""
AI Security Analysis Service using LangGraph.
Implements the "Logic Hub" for security analysis of code changes.
"""

import os
import json
from typing import Dict, List, Any, Optional
from datetime import datetime

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from langgraph.graph import StateGraph, END
from langchain_core.messages import HumanMessage, AIMessage
from langchain_openai import ChatOpenAI
from anthropic import Anthropic

app = FastAPI(title="AI Security Analysis Service", version="1.0.0")

# Initialize LLMs
try:
    openai_client = ChatOpenAI(model="gpt-4o-mini")
    anthropic_client = Anthropic()
except:
    print("Warning: LLM clients not initialized. Check API keys.")
    openai_client = None
    anthropic_client = None

class CodeDiff(BaseModel):
    file_path: str
    diff: str
    language: str

class ASTContext(BaseModel):
    functions: List[Dict[str, Any]]
    imports: List[Dict[str, Any]]
    routes: List[Dict[str, Any]]

class SemgrepFinding(BaseModel):
    rule_id: str
    message: str
    severity: str
    file_path: str
    line: int

class AnalysisRequest(BaseModel):
    diff: CodeDiff
    ast_context: ASTContext
    semgrep_findings: List[SemgrepFinding] = []

class SecurityFinding(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    file_path: str
    line: int
    recommendation: str
    confidence: float
    cwe: Optional[str] = None

class AnalysisResponse(BaseModel):
    findings: List[SecurityFinding]
    risk_score: float
    analysis_time: float
    success: bool
    error: Optional[str] = None

class AnalysisState(BaseModel):
    diff: CodeDiff
    ast_context: ASTContext
    semgrep_findings: List[SemgrepFinding]
    raw_findings: List[Dict[str, Any]]
    filtered_findings: List[Dict[str, Any]]
    final_findings: List[SecurityFinding]

def create_security_auditor_prompt() -> str:
    """Create the security auditor persona prompt."""
    return """You are an expert security auditor specializing in AI-generated code vulnerabilities. 
Your task is to analyze code changes for security flaws, particularly:

1. **IDOR (Insecure Direct Object Reference)**: Functions that access/delete/modify resources without proper authorization checks
2. **Injection Flaws**: SQL injection, command injection, especially in AI-generated code
3. **Authentication Bypass**: Missing auth checks in sensitive operations
4. **Data Exposure**: Sensitive data leaks through API responses
5. **Insecure AI Patterns**: Prompt injection vulnerabilities, insecure tool usage

Focus on LOGIC flaws rather than syntax errors. Look for:
- Functions that process user input without validation
- Database operations without user ownership checks
- API endpoints missing authentication middleware
- AI agent tools with dangerous operations without safeguards

For each finding, provide:
- Clear description of the vulnerability
- Severity level (Critical/High/Medium/Low)
- Specific line number
- Actionable recommendation
- Confidence score (0.0-1.0)
- Relevant CWE identifier if applicable

Be precise and provide concrete fixes. Avoid false positives."""

def analyze_with_llm(state: AnalysisState) -> AnalysisState:
    """Analyze code changes using LLM for security vulnerabilities."""
    if not anthropic_client:
        return state
    
    # Prepare context for LLM
    context = {
        "diff": state.diff.diff,
        "file_path": state.diff.file_path,
        "language": state.diff.language,
        "functions": state.ast_context.functions,
        "imports": state.ast_context.imports,
        "routes": state.ast_context.routes,
        "semgrep_findings": [f.dict() for f in state.semgrep_findings]
    }
    
    prompt = f"""
{create_security_auditor_prompt()}

CODE TO ANALYZE:
File: {context['file_path']}
Language: {context['language']}

DIFF:
{context['diff']}

FUNCTIONS IN FILE:
{json.dumps(context['functions'], indent=2)}

API ROUTES:
{json.dumps(context['routes'], indent=2)}

SEMGREP FINDINGS:
{json.dumps(context['semgrep_findings'], indent=2)}

Analyze this code for security vulnerabilities and respond with JSON:
{{
    "findings": [
        {{
            "title": "Vulnerability title",
            "description": "Detailed description",
            "severity": "high|medium|low|critical",
            "line": 123,
            "recommendation": "Specific fix recommendation",
            "confidence": 0.8,
            "cwe": "CWE-123"
        }}
    ]
}}
"""
    
    try:
        response = anthropic_client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=4000,
            messages=[{"role": "user", "content": prompt}]
        )
        
        # Parse LLM response
        response_text = response.content[0].text
        if "```json" in response_text:
            json_start = response_text.find("```json") + 7
            json_end = response_text.find("```", json_start)
            json_text = response_text[json_start:json_end].strip()
        else:
            # Try to find JSON in the response
            json_start = response_text.find("{")
            json_end = response_text.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                json_text = response_text[json_start:json_end]
            else:
                json_text = "{}"
        
        llm_findings = json.loads(json_text)
        state.raw_findings = llm_findings.get("findings", [])
        
    except Exception as e:
        print(f"LLM analysis error: {e}")
        state.raw_findings = []
    
    return state

def filter_findings(state: AnalysisState) -> AnalysisState:
    """Filter and prioritize findings based on context and reachability."""
    filtered = []
    
    for finding in state.raw_findings:
        # Apply filtering logic
        confidence = finding.get("confidence", 0.0)
        severity = finding.get("severity", "low")
        
        # Filter out low-confidence findings
        if confidence < 0.3:
            continue
        
        # Boost severity for API endpoints
        if state.ast_context.routes:
            finding["severity"] = boost_severity_for_api(finding["severity"])
        
        filtered.append(finding)
    
    state.filtered_findings = filtered
    return state

def boost_severity_for_api(severity: str) -> str:
    """Boost severity level for API-related vulnerabilities."""
    severity_map = {
        "low": "medium",
        "medium": "high", 
        "high": "critical",
        "critical": "critical"
    }
    return severity_map.get(severity, severity)

def calculate_risk_score(state: AnalysisState) -> float:
    """Calculate overall risk score for the changes."""
    if not state.filtered_findings:
        return 0.0
    
    severity_weights = {
        "low": 1.0,
        "medium": 3.0,
        "high": 7.0,
        "critical": 10.0
    }
    
    total_score = 0.0
    for finding in state.filtered_findings:
        severity = finding.get("severity", "low")
        confidence = finding.get("confidence", 0.5)
        weight = severity_weights.get(severity, 1.0)
        total_score += weight * confidence
    
    # Normalize to 0-10 scale
    max_possible_score = len(state.filtered_findings) * 10.0
    if max_possible_score > 0:
        return min(10.0, (total_score / max_possible_score) * 10.0)
    
    return 0.0

def finalize_findings(state: AnalysisState) -> AnalysisState:
    """Convert findings to final format."""
    final_findings = []
    
    for i, finding in enumerate(state.filtered_findings):
        final_finding = SecurityFinding(
            id=f"aisec-{datetime.now().strftime('%Y%m%d')}-{i+1:03d}",
            title=finding.get("title", "Security Issue"),
            description=finding.get("description", ""),
            severity=finding.get("severity", "medium"),
            file_path=state.diff.file_path,
            line=finding.get("line", 1),
            recommendation=finding.get("recommendation", ""),
            confidence=finding.get("confidence", 0.5),
            cwe=finding.get("cwe")
        )
        final_findings.append(final_finding)
    
    state.final_findings = final_findings
    return state

# Build the analysis graph
def build_analysis_graph():
    """Build the LangGraph for security analysis."""
    workflow = StateGraph(AnalysisState)
    
    # Add nodes
    workflow.add_node("analyze_llm", analyze_with_llm)
    workflow.add_node("filter_findings", filter_findings)
    workflow.add_node("finalize_findings", finalize_findings)
    
    # Add edges
    workflow.set_entry_point("analyze_llm")
    workflow.add_edge("analyze_llm", "filter_findings")
    workflow.add_edge("filter_findings", "finalize_findings")
    workflow.add_edge("finalize_findings", END)
    
    return workflow.compile()

analysis_graph = build_analysis_graph()

@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_security(request: AnalysisRequest):
    """Analyze code changes for security vulnerabilities."""
    start_time = datetime.now()
    
    try:
        # Initialize state
        state = AnalysisState(
            diff=request.diff,
            ast_context=request.ast_context,
            semgrep_findings=request.semgrep_findings,
            raw_findings=[],
            filtered_findings=[],
            final_findings=[]
        )
        
        # Run analysis graph
        result = analysis_graph.invoke(state)
        
        # Calculate risk score
        risk_score = calculate_risk_score(result)
        
        # Calculate analysis time
        analysis_time = (datetime.now() - start_time).total_seconds()
        
        return AnalysisResponse(
            findings=result.final_findings,
            risk_score=risk_score,
            analysis_time=analysis_time,
            success=True
        )
    
    except Exception as e:
        return AnalysisResponse(
            findings=[],
            risk_score=0.0,
            analysis_time=0.0,
            success=False,
            error=str(e)
        )

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "security-analysis"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
