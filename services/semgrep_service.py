#!/usr/bin/env python3
"""
Semgrep integration service for deterministic security scanning.
Provides fast rule-based scanning with custom AI-generated code patterns.
"""

import os
import json
import subprocess
import tempfile
from typing import Dict, List, Any, Optional
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Semgrep Service", version="1.0.0")

class SemgrepRule(BaseModel):
    id: str
    message: str
    severity: str
    languages: List[str]
    pattern: str
    metadata: Dict[str, Any] = {}

class SemgrepFinding(BaseModel):
    rule_id: str
    message: str
    severity: str
    file_path: str
    line: int
    column: int
    lines: str
    metadata: Dict[str, Any] = {}

class ScanRequest(BaseModel):
    file_paths: List[str]
    languages: List[str] = ["python", "typescript"]
    custom_rules: Optional[List[SemgrepRule]] = None

class ScanResponse(BaseModel):
    findings: List[SemgrepFinding]
    scan_time: float
    rules_triggered: List[str]
    success: bool
    error: Optional[str] = None

# Custom AI-generated code rules
AI_GENERATED_RULES = [
    {
        "id": "hardcoded-openai-keys",
        "message": "Hardcoded OpenAI API key detected",
        "severity": "ERROR",
        "languages": ["python", "typescript"],
        "pattern": |
          """
          pattern-either:
            - pattern: |
                $API_KEY = "sk-..."
            - pattern: |
                api_key = "sk-..."
            - pattern: |
                OPENAI_API_KEY = "sk-..."
            - pattern: |
                openai.api_key = "sk-..."
          """,
        "metadata": {
            "category": "secrets",
            "ai_generated": True,
            "description": "LLMs often generate code with hardcoded API keys"
        }
    },
    {
        "id": "missing-llm-input-sanitization",
        "message": "LLM input not sanitized before processing",
        "severity": "WARNING", 
        "languages": ["python"],
        "pattern": |
          """
          patterns:
            - pattern-inside: |
                def $FUNC(..., $INPUT: str, ...):
                    ...
            - pattern-either:
                - pattern: |
                    $LLM.$METHOD($INPUT, ...)
                - pattern: |
                    client.$METHOD(messages=[{"role": "user", "content": $INPUT}])
                - pattern: |
                    prompt = $INPUT
          """,
        "metadata": {
            "category": "llm-security",
            "ai_generated": True,
            "description": "User input passed directly to LLM without validation"
        }
    },
    {
        "id": "over-permissive-cors-in-dev",
        "message": "Overly permissive CORS configuration (likely dev code)",
        "severity": "WARNING",
        "languages": ["python", "typescript"],
        "pattern": |
          """
          pattern-either:
            - pattern: |
                CORS(..., allow_origins=["*"])
            - pattern: |
                app.add_middleware(CORSMiddleware, allow_origins=["*"])
            - pattern: |
                cors = CORS(app, resources={r"/*": {"origins": "*"}})
            - pattern: |
                app.use(cors({origin: '*'}))
          """,
        "metadata": {
            "category": "configuration",
            "ai_generated": True,
            "description": "LLMs often generate demo-grade CORS settings"
        }
    },
    {
        "id": "insecure-shell-execution",
        "message": "Insecure shell execution with user input",
        "severity": "ERROR",
        "languages": ["python"],
        "pattern": |
          """
          pattern-either:
            - pattern: |
                subprocess.run($CMD, shell=True, ...)
            - pattern: |
                os.system($CMD)
            - pattern: |
                os.popen($CMD)
          metavariable-regex:
            $VAR: |
                .*(input|user|request|param|arg).*
          """,
        "metadata": {
            "category": "injection",
            "ai_generated": True,
            "description": "Command injection vulnerability in AI-generated code"
        }
    },
    {
        "id": "sql-injection-string-format",
        "message": "Potential SQL injection via string formatting",
        "severity": "ERROR",
        "languages": ["python"],
        "pattern": |
          """
          pattern-either:
            - pattern: |
                $QUERY = f"...{$VAR}..."
            - pattern: |
                $QUERY = "...".format($VAR, ...)
            - pattern: |
                $QUERY = "..." % $VAR
            - pattern-inside: |
                $DB.execute($QUERY, ...)
          metavariable-regex:
            $VAR: |
                .*(input|user|request|param|id|name).*
          """,
        "metadata": {
            "category": "injection",
            "ai_generated": True,
            "description": "SQL injection via string formatting in LLM-generated code"
        }
    }
]

def create_semgrep_config(custom_rules: Optional[List[SemgrepRule]] = None) -> str:
    """Create Semgrep configuration file with custom rules."""
    rules = AI_GENERATED_RULES.copy()
    
    if custom_rules:
        rules.extend([rule.dict() for rule in custom_rules])
    
    config = {
        "rules": rules
    }
    
    return json.dumps(config, indent=2)

def run_semgrep_scan(file_paths: List[str], config_content: str) -> Dict[str, Any]:
    """Run Semgrep scan on given files with custom configuration."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as config_file:
        config_file.write(config_content)
        config_path = config_file.name
    
    try:
        # Build semgrep command
        cmd = [
            "semgrep",
            "--config", config_path,
            "--json",
            "--quiet",
            "--no-rewrite-rule-ids",
            "--metrics=off"
        ]
        
        # Add file paths
        cmd.extend(file_paths)
        
        # Run semgrep
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30  # 30 second timeout
        )
        
        if result.returncode == 0:
            return json.loads(result.stdout)
        else:
            # Semgrep returns 1 when findings are found
            if result.returncode == 1 and result.stdout:
                return json.loads(result.stdout)
            else:
                raise Exception(f"Semgrep failed: {result.stderr}")
    
    except subprocess.TimeoutExpired:
        raise Exception("Semgrep scan timed out")
    except json.JSONDecodeError as e:
        raise Exception(f"Failed to parse Semgrep output: {e}")
    finally:
        # Clean up temporary config file
        os.unlink(config_path)

def convert_semgrep_finding(raw_finding: Dict[str, Any]) -> SemgrepFinding:
    """Convert raw Semgrep finding to our model."""
    return SemgrepFinding(
        rule_id=raw_finding.get("check_id", ""),
        message=raw_finding.get("message", ""),
        severity=raw_finding.get("extra", {}).get("severity", "INFO"),
        file_path=raw_finding.get("path", ""),
        line=raw_finding.get("start", {}).get("line", 0),
        column=raw_finding.get("start", {}).get("col", 0),
        lines=raw_finding.get("extra", {}).get("lines", ""),
        metadata=raw_finding.get("extra", {}).get("metadata", {})
    )

@app.post("/scan", response_model=ScanResponse)
async def scan_with_semgrep(request: ScanRequest):
    """Scan files using Semgrep with custom AI-generated rules."""
    import time
    start_time = time.time()
    
    try:
        # Validate files exist
        valid_files = []
        for file_path in request.file_paths:
            if os.path.exists(file_path):
                valid_files.append(file_path)
        
        if not valid_files:
            return ScanResponse(
                findings=[],
                scan_time=0.0,
                rules_triggered=[],
                success=False,
                error="No valid files found"
            )
        
        # Create Semgrep configuration
        config_content = create_semgrep_config(request.custom_rules)
        
        # Run scan
        scan_result = run_semgrep_scan(valid_files, config_content)
        
        # Convert findings
        findings = []
        rules_triggered = set()
        
        for result in scan_result.get("results", []):
            finding = convert_semgrep_finding(result)
            findings.append(finding)
            rules_triggered.add(finding.rule_id)
        
        scan_time = time.time() - start_time
        
        return ScanResponse(
            findings=findings,
            scan_time=scan_time,
            rules_triggered=list(rules_triggered),
            success=True
        )
    
    except Exception as e:
        return ScanResponse(
            findings=[],
            scan_time=time.time() - start_time,
            rules_triggered=[],
            success=False,
            error=str(e)
        )

@app.get("/rules")
async def get_available_rules():
    """Get list of available AI-generated rules."""
    return {
        "rules": AI_GENERATED_RULES,
        "count": len(AI_GENERATED_RULES)
    }

@app.post("/rules/validate")
async def validate_custom_rule(rule: SemgrepRule):
    """Validate a custom Semgrep rule."""
    try:
        # Create a temporary config with just this rule
        config = {
            "rules": [rule.dict()]
        }
        config_content = json.dumps(config, indent=2)
        
        # Test the rule on a simple Python file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as test_file:
            test_file.write("# Test file\nprint('hello')\n")
            test_file_path = test_file.name
        
        try:
            # Try to run semgrep with this rule
            scan_result = run_semgrep_scan([test_file_path], config_content)
            return {"valid": True, "message": "Rule syntax is valid"}
        except Exception as e:
            return {"valid": False, "error": str(e)}
        finally:
            os.unlink(test_file_path)
    
    except Exception as e:
        return {"valid": False, "error": f"Validation failed: {str(e)}"}

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    # Check if semgrep is available
    try:
        result = subprocess.run(
            ["semgrep", "--version"],
            capture_output=True,
            text=True,
            timeout=5
        )
        semgrep_available = result.returncode == 0
    except:
        semgrep_available = False
    
    return {
        "status": "healthy" if semgrep_available else "degraded",
        "service": "semgrep-scanner",
        "semgrep_available": semgrep_available
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8002)
