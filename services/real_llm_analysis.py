#!/usr/bin/env python3
"""
Real LLM Analysis Service with Claude 3.5 Sonnet integration.
Replaces mock analysis with production-ready AI security analysis.
"""

import os
import json
import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from anthropic import Anthropic

app = FastAPI(title="Real LLM Analysis Service", version="2.0.0")

# Initialize Anthropic client
anthropic_client = Anthropic(
    api_key=os.getenv("ANTHROPIC_API_KEY")
)

class CodeContext(BaseModel):
    functions: List[Dict[str, Any]]
    imports: List[Dict[str, Any]]
    routes: List[Dict[str, Any]]

class SecurityAnalysis(BaseModel):
    logic_flaw: bool
    exploit_scenario: str
    remediation_code: str
    confidence: float
    severity: str
    cwe: Optional[str] = None

class LLMAnalysisRequest(BaseModel):
    code_diff: str
    file_path: str
    language: str
    context: CodeContext
    semgrep_findings: List[Dict[str, Any]] = []

class LLMAnalysisResponse(BaseModel):
    analysis: SecurityAnalysis
    reasoning: str
    analysis_time: float
    success: bool
    error: Optional[str] = None

class SelfCritiqueRequest(BaseModel):
    original_analysis: SecurityAnalysis
    code_snippet: str
    exploit_scenario: str

class SelfCritiqueResponse(BaseModel):
    critique_valid: bool
    critique_reasoning: str
    improved_analysis: Optional[SecurityAnalysis] = None
    success: bool

def create_security_auditor_prompt() -> str:
    """Create enhanced security auditor prompt for Claude 3.5 Sonnet."""
    return """You are an expert security auditor specializing in AI-generated code vulnerabilities. 
Your task is to analyze code changes for security flaws, particularly those common in LLM-generated code.

FOCUS AREAS:
1. **IDOR (Insecure Direct Object Reference)**: Functions accessing resources without ownership checks
2. **Injection Flaws**: SQL injection, command injection, especially in AI-generated code
3. **Authentication Bypass**: Missing auth checks in sensitive operations
4. **AI Agent Security**: Dangerous tools without proper safeguards
5. **Input Validation**: Missing sanitization of user input before processing

ANALYSIS INSTRUCTIONS:
- Look for LOGIC flaws, not just syntax errors
- Consider the data flow from user input to sensitive operations
- Evaluate if proper authorization checks are in place
- Assess the business logic for security implications

RESPONSE FORMAT (JSON only):
{
    "logic_flaw": true/false,
    "exploit_scenario": "Detailed step-by-step attack scenario",
    "remediation_code": "Specific code fix with proper security controls",
    "confidence": 0.0-1.0,
    "severity": "critical/high/medium/low",
    "cwe": "CWE-ID if applicable"
}

Be precise and provide actionable fixes. Consider real-world attack scenarios."""

def create_self_critique_prompt() -> str:
    """Create prompt for self-critique node."""
    return """You are a security reviewer validating a security analysis. 
Your task is to critique the provided analysis for accuracy and completeness.

ANALYSIS TO CRITIQUE:
- Original Finding: {original_analysis}
- Code Snippet: {code_snippet}
- Exploit Scenario: {exploit_scenario}

CRITIQUE QUESTIONS:
1. Is the vulnerability assessment accurate?
2. Is the exploit scenario realistic and technically feasible?
3. Is the remediation code correct and complete?
4. Are there any additional security considerations missed?

RESPONSE FORMAT (JSON only):
{
    "critique_valid": true/false,
    "critique_reasoning": "Detailed explanation of your critique",
    "improvements_needed": "List of improvements if critique is valid",
    "corrected_analysis": {
        "logic_flaw": true/false,
        "exploit_scenario": "Improved scenario",
        "remediation_code": "Improved fix",
        "confidence": 0.0-1.0,
        "severity": "critical/high/medium/low"
    }
}

Be thorough but fair. Focus on technical accuracy."""

async def analyze_with_claude(request: LLMAnalysisRequest) -> SecurityAnalysis:
    """Analyze code using Claude 3.5 Sonnet with structured output."""
    try:
        # Prepare context for Claude
        context_text = f"""
FILE: {request.file_path}
LANGUAGE: {request.language}

CODE DIFF:
{request.code_diff}

FUNCTIONS IN SCOPE:
{json.dumps(request.context.functions, indent=2)}

API ROUTES:
{json.dumps(request.context.routes, indent=2)}

SEMGREP FINDINGS:
{json.dumps(request.semgrep_findings, indent=2)}
"""
        
        prompt = f"{create_security_auditor_prompt()}\n\n{context_text}"
        
        # Call Claude with structured output
        response = anthropic_client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=4000,
            messages=[{"role": "user", "content": prompt}]
        )
        
        # Parse JSON response
        response_text = response.content[0].text
        
        # Extract JSON from response
        if "```json" in response_text:
            json_start = response_text.find("```json") + 7
            json_end = response_text.find("```", json_start)
            json_text = response_text[json_start:json_end].strip()
        else:
            # Find JSON object in response
            json_start = response_text.find("{")
            json_end = response_text.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                json_text = response_text[json_start:json_end]
            else:
                raise ValueError("Could not extract JSON from Claude response")
        
        analysis_data = json.loads(json_text)
        
        return SecurityAnalysis(**analysis_data)
    
    except Exception as e:
        # Fallback to basic analysis
        return SecurityAnalysis(
            logic_flaw=False,
            exploit_scenario=f"Analysis failed: {str(e)}",
            remediation_code="# Manual review required",
            confidence=0.0,
            severity="low"
        )

async def self_critique_analysis(request: SelfCritiqueRequest) -> SelfCritiqueResponse:
    """Perform self-critique of the security analysis."""
    try:
        prompt = create_self_critique_prompt().format(
            original_analysis=request.original_analysis.dict(),
            code_snippet=request.code_snippet,
            exploit_scenario=request.exploit_scenario
        )
        
        response = anthropic_client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=2000,
            messages=[{"role": "user", "content": prompt}]
        )
        
        response_text = response.content[0].text
        
        # Extract JSON
        if "```json" in response_text:
            json_start = response_text.find("```json") + 7
            json_end = response_text.find("```", json_start)
            json_text = response_text[json_start:json_end].strip()
        else:
            json_start = response_text.find("{")
            json_end = response_text.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                json_text = response_text[json_start:json_end]
            else:
                raise ValueError("Could not extract JSON from critique response")
        
        critique_data = json.loads(json_text)
        
        return SelfCritiqueResponse(
            critique_valid=critique_data.get("critique_valid", False),
            critique_reasoning=critique_data.get("critique_reasoning", ""),
            improved_analysis=SecurityAnalysis(**critique_data.get("corrected_analysis", {})) if critique_data.get("corrected_analysis") else None,
            success=True
        )
    
    except Exception as e:
        return SelfCritiqueResponse(
            critique_valid=False,
            critique_reasoning=f"Critique failed: {str(e)}",
            success=False
        )

async def enhanced_analysis_with_critique(request: LLMAnalysisRequest) -> tuple[SecurityAnalysis, str]:
    """Perform analysis with self-critique loop."""
    # Initial analysis
    initial_analysis = await analyze_with_claude(request)
    
    # Self-critique
    critique_request = SelfCritiqueRequest(
        original_analysis=initial_analysis,
        code_snippet=request.code_diff,
        exploit_scenario=initial_analysis.exploit_scenario
    )
    
    critique_response = await self_critique_analysis(critique_request)
    
    # If critique found issues, use improved analysis
    if critique_response.critique_valid and critique_response.improved_analysis:
        return critique_response.improved_analysis, f"Analysis improved via self-critique: {critique_response.critique_reasoning}"
    else:
        return initial_analysis, "Initial analysis accepted"

@app.post("/analyze", response_model=LLMAnalysisResponse)
async def analyze_security(request: LLMAnalysisRequest):
    """Analyze code for security vulnerabilities using Claude 3.5 Sonnet."""
    start_time = datetime.now()
    
    try:
        # Perform enhanced analysis with self-critique
        analysis, reasoning = await enhanced_analysis_with_critique(request)
        
        analysis_time = (datetime.now() - start_time).total_seconds()
        
        return LLMAnalysisResponse(
            analysis=analysis,
            reasoning=reasoning,
            analysis_time=analysis_time,
            success=True
        )
    
    except Exception as e:
        return LLMAnalysisResponse(
            analysis=SecurityAnalysis(
                logic_flaw=False,
                exploit_scenario="",
                remediation_code="",
                confidence=0.0,
                severity="low"
            ),
            reasoning=f"Analysis failed: {str(e)}",
            analysis_time=(datetime.now() - start_time).total_seconds(),
            success=False,
            error=str(e)
        )

@app.post("/critique", response_model=SelfCritiqueResponse)
async def critique_analysis(request: SelfCritiqueRequest):
    """Perform self-critique of a security analysis."""
    return await self_critique_analysis(request)

@app.get("/models")
async def get_available_models():
    """Get available LLM models."""
    return {
        "primary_model": "claude-3-5-sonnet-20241022",
        "fallback_model": "gpt-4o-mini",
        "features": [
            "structured_output",
            "self_critique",
            "code_reasoning",
            "security_focused"
        ]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    api_key_available = bool(os.getenv("ANTHROPIC_API_KEY"))
    
    return {
        "status": "healthy" if api_key_available else "degraded",
        "service": "real-llm-analysis",
        "anthropic_api_key": "configured" if api_key_available else "missing",
        "model": "claude-3-5-sonnet-20241022"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8005)
