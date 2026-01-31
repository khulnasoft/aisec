#!/usr/bin/env python3
"""
AI-Powered Safe Fix Engine - Generates surgical, non-breaking code changes.
Implements minimal diff generation with syntax validation and multi-strategy fixes.
"""

import os
import json
import difflib
import re
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Safe Fix Engine", version="4.0.0")

# Service endpoints
LLM_SERVICE = os.getenv("LLM_SERVICE", "http://localhost:8005")
AST_SERVICE = os.getenv("AST_SERVICE", "http://localhost:8009")

class FixStrategy(Enum):
    PATCH = "patch"           # Minimal change - add missing check
    REFACTOR = "refactor"     # Best practice - rewrite function securely
    LIBRARY = "library"       # Swap dangerous library for secure one

class FixRequest(BaseModel):
    finding: Dict[str, Any]
    file_path: str
    original_code: str
    language: str
    strategy: FixStrategy = FixStrategy.PATCH
    context: Dict[str, Any] = {}

class FixResponse(BaseModel):
    success: bool
    diff: Optional[str] = None
    fixed_code: Optional[str] = None
    explanation: str
    strategy_used: FixStrategy
    syntax_valid: bool
    confidence: float
    alternative_strategies: List[Dict[str, Any]] = []
    metadata: Dict[str, Any] = {}
    error: Optional[str] = None

class FixValidationRequest(BaseModel):
    code: str
    language: str
    original_code: str

class FixValidationResponse(BaseModel):
    syntax_valid: bool
    parseable: bool
    equivalent: bool
    errors: List[str] = []
    warnings: List[str] = []

class FixFeedbackRequest(BaseModel):
    fix_id: str
    action: str  # "applied", "modified", "rejected"
    reason: Optional[str] = None
    developer_id: str
    file_path: str

class SafeFixEngine:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=60.0)
    
    async def generate_fix(self, request: FixRequest) -> FixResponse:
        """Generate a safe fix for a security finding."""
        try:
            # Extract vulnerability context
            vulnerability_type = self.extract_vulnerability_type(request.finding)
            
            # Generate fix based on strategy
            if request.strategy == FixStrategy.PATCH:
                fix_result = await self.generate_patch_fix(request, vulnerability_type)
            elif request.strategy == FixStrategy.REFACTOR:
                fix_result = await self.generate_refactor_fix(request, vulnerability_type)
            elif request.strategy == FixStrategy.LIBRARY:
                fix_result = await self.generate_library_fix(request, vulnerability_type)
            else:
                raise ValueError(f"Unknown strategy: {request.strategy}")
            
            # Validate the generated fix
            validation = await self.validate_fix(
                fix_result["fixed_code"],
                request.language,
                request.original_code
            )
            
            # Generate alternative strategies
            alternatives = await self.generate_alternatives(request, vulnerability_type)
            
            return FixResponse(
                success=validation.syntax_valid,
                diff=fix_result["diff"],
                fixed_code=fix_result["fixed_code"],
                explanation=fix_result["explanation"],
                strategy_used=request.strategy,
                syntax_valid=validation.syntax_valid,
                confidence=fix_result["confidence"],
                alternative_strategies=alternatives,
                metadata={
                    "vulnerability_type": vulnerability_type,
                    "validation": validation.dict(),
                    "generation_time": datetime.now().isoformat()
                }
            )
        
        except Exception as e:
            return FixResponse(
                success=False,
                explanation=f"Fix generation failed: {str(e)}",
                strategy_used=request.strategy,
                syntax_valid=False,
                confidence=0.0,
                error=str(e)
            )
    
    def extract_vulnerability_type(self, finding: Dict[str, Any]) -> str:
        """Extract vulnerability type from finding."""
        title = finding.get("title", "").lower()
        description = finding.get("description", "").lower()
        
        # Common vulnerability patterns
        if "sql injection" in title or "sql" in description:
            return "sql_injection"
        elif "idor" in title or "authorization" in description:
            return "idor"
        elif "command injection" in title or "command" in description:
            return "command_injection"
        elif "xss" in title or "cross-site scripting" in description:
            return "xss"
        elif "path traversal" in title or "directory" in description:
            return "path_traversal"
        elif "hardcoded" in title or "secret" in description:
            return "hardcoded_secret"
        elif "cors" in title or "cross-origin" in description:
            return "cors_misconfig"
        else:
            return "general"
    
    async def generate_patch_fix(self, request: FixRequest, vuln_type: str) -> Dict[str, Any]:
        """Generate minimal patch fix."""
        prompt = self.build_patch_prompt(request, vuln_type)
        
        response = await self.client.post(
            f"{LLM_SERVICE}/analyze",
            json={
                "code_diff": prompt,
                "file_path": request.file_path,
                "language": request.language,
                "context": {
                    "strategy": "patch",
                    "vulnerability_type": vuln_type,
                    "minimal_change": True
                }
            }
        )
        
        if response.status_code != 200:
            raise Exception(f"LLM service error: {response.text}")
        
        result = response.json()
        analysis = result.get("analysis", {})
        
        # Extract the fixed code and diff
        fixed_code = self.extract_fixed_code(analysis.get("response", ""))
        diff = self.generate_diff(request.original_code, fixed_code, request.file_path)
        
        return {
            "fixed_code": fixed_code,
            "diff": diff,
            "explanation": analysis.get("explanation", ""),
            "confidence": analysis.get("confidence", 0.7)
        }
    
    async def generate_refactor_fix(self, request: FixRequest, vuln_type: str) -> Dict[str, Any]:
        """Generate best practice refactor fix."""
        prompt = self.build_refactor_prompt(request, vuln_type)
        
        response = await self.client.post(
            f"{LLM_SERVICE}/analyze",
            json={
                "code_diff": prompt,
                "file_path": request.file_path,
                "language": request.language,
                "context": {
                    "strategy": "refactor",
                    "vulnerability_type": vuln_type,
                    "best_practice": True
                }
            }
        )
        
        if response.status_code != 200:
            raise Exception(f"LLM service error: {response.text}")
        
        result = response.json()
        analysis = result.get("analysis", {})
        
        fixed_code = self.extract_fixed_code(analysis.get("response", ""))
        diff = self.generate_diff(request.original_code, fixed_code, request.file_path)
        
        return {
            "fixed_code": fixed_code,
            "diff": diff,
            "explanation": analysis.get("explanation", ""),
            "confidence": analysis.get("confidence", 0.8)
        }
    
    async def generate_library_fix(self, request: FixRequest, vuln_type: str) -> Dict[str, Any]:
        """Generate library swap fix."""
        prompt = self.build_library_prompt(request, vuln_type)
        
        response = await self.client.post(
            f"{LLM_SERVICE}/analyze",
            json={
                "code_diff": prompt,
                "file_path": request.file_path,
                "language": request.language,
                "context": {
                    "strategy": "library",
                    "vulnerability_type": vuln_type,
                    "secure_library": True
                }
            }
        )
        
        if response.status_code != 200:
            raise Exception(f"LLM service error: {response.text}")
        
        result = response.json()
        analysis = result.get("analysis", {})
        
        fixed_code = self.extract_fixed_code(analysis.get("response", ""))
        diff = self.generate_diff(request.original_code, fixed_code, request.file_path)
        
        return {
            "fixed_code": fixed_code,
            "diff": diff,
            "explanation": analysis.get("explanation", ""),
            "confidence": analysis.get("confidence", 0.9)
        }
    
    def build_patch_prompt(self, request: FixRequest, vuln_type: str) -> str:
        """Build prompt for minimal patch fix."""
        line_number = request.finding.get("line", 1)
        
        prompt = f"""Generate a MINIMAL patch fix for this {vuln_type.replace('_', ' ')} vulnerability.

REQUIREMENTS:
1. Make the SMALLEST possible change to fix the vulnerability
2. Preserve existing code structure and style
3. Do NOT rewrite the entire function
4. Add only the necessary security check
5. Maintain backward compatibility

VULNERABLE CODE:
```{request.language}
{request.original_code}
```

VULNERABILITY:
- Type: {vuln_type.replace('_', ' ')}
- Location: Line {line_number}
- Description: {request.finding.get('description', '')}

Generate ONLY the fixed code in a single code block. Focus on minimal surgical fix."""
        
        return prompt
    
    def build_refactor_prompt(self, request: FixRequest, vuln_type: str) -> str:
        """Build prompt for best practice refactor."""
        prompt = f"""Generate a SECURE refactor fix for this {vuln_type.replace('_', ' ')} vulnerability.

REQUIREMENTS:
1. Rewrite the function following security best practices
2. Use proper input validation and sanitization
3. Follow secure coding standards for {request.language}
4. Maintain the same functionality
5. Add proper error handling
6. Use secure libraries/patterns

VULNERABLE CODE:
```{request.language}
{request.original_code}
```

VULNERABILITY:
- Type: {vuln_type.replace('_', ' ')}
- Description: {request.finding.get('description', '')}

Generate the complete secure function in a single code block."""
        
        return prompt
    
    def build_library_prompt(self, request: FixRequest, vuln_type: str) -> str:
        """Build prompt for library swap fix."""
        library_mapping = {
            "sql_injection": "Use parameterized queries (cursor.execute with parameters)",
            "command_injection": "Use subprocess.run with shell=False",
            "xss": "Use proper HTML escaping libraries",
            "path_traversal": "Use os.path.join and validate paths"
        }
        
        secure_approach = library_mapping.get(vuln_type, "Use secure alternatives")
        
        prompt = f"""Generate a fix using SECURE LIBRARIES for this {vuln_type.replace('_', ' ')} vulnerability.

REQUIREMENTS:
1. Replace dangerous functions with secure library alternatives
2. {secure_approach}
3. Maintain the same functionality
4. Follow modern {request.language} security practices

VULNERABLE CODE:
```{request.language}
{request.original_code}
```

VULNERABILITY:
- Type: {vuln_type.replace('_', ' ')}
- Description: {request.finding.get('description', '')}

Generate the complete secure code using proper libraries in a single code block."""
        
        return prompt
    
    def extract_fixed_code(self, llm_response: str) -> str:
        """Extract fixed code from LLM response."""
        # Look for code blocks
        code_blocks = re.findall(r'```(?:python|typescript|javascript)?\n(.*?)\n```', llm_response, re.DOTALL)
        
        if code_blocks:
            return code_blocks[0].strip()
        
        # Fallback: try to extract code after specific markers
        markers = ["Fixed code:", "Here's the fix:", "Secure version:"]
        for marker in markers:
            if marker in llm_response:
                parts = llm_response.split(marker, 1)
                if len(parts) > 1:
                    return parts[1].strip()
        
        # Last resort: return the whole response
        return llm_response.strip()
    
    def generate_diff(self, original: str, fixed: str, file_path: str) -> str:
        """Generate unified diff between original and fixed code."""
        original_lines = original.splitlines(keepends=True)
        fixed_lines = fixed.splitlines(keepends=True)
        
        diff = difflib.unified_diff(
            original_lines,
            fixed_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm=""
        )
        
        return "".join(diff)
    
    async def validate_fix(self, fixed_code: str, language: str, original_code: str) -> FixValidationResponse:
        """Validate that the fix is syntactically correct and equivalent."""
        try:
            # Parse the fixed code with AST service
            response = await self.client.post(
                f"{AST_SERVICE}/parse",
                json={
                    "file_path": "fixed_code",
                    "language": language,
                    "content": fixed_code,
                    "extract_symbols": True,
                    "extract_calls": False,
                    "extract_snippets": False
                }
            )
            
            syntax_valid = response.status_code == 200
            errors = []
            warnings = []
            
            if not syntax_valid:
                errors.append("Generated code has syntax errors")
            
            # Check if the fix is equivalent (has similar structure)
            equivalent = await self.check_equivalence(original_code, fixed_code, language)
            
            return FixValidationResponse(
                syntax_valid=syntax_valid,
                parseable=syntax_valid,
                equivalent=equivalent,
                errors=errors,
                warnings=warnings
            )
        
        except Exception as e:
            return FixValidationResponse(
                syntax_valid=False,
                parseable=False,
                equivalent=False,
                errors=[f"Validation failed: {str(e)}"]
            )
    
    async def check_equivalence(self, original: str, fixed: str, language: str) -> bool:
        """Check if the fixed code maintains equivalent functionality."""
        # Simple heuristic: check if function signatures are preserved
        if language == "python":
            orig_funcs = re.findall(r'def\s+(\w+)\s*\(', original)
            fixed_funcs = re.findall(r'def\s+(\w+)\s*\(', fixed)
            return set(orig_funcs) == set(fixed_funcs)
        
        # For other languages, do basic structure comparison
        return len(original.split('\n')) > 5 and len(fixed.split('\n')) > 5
    
    async def generate_alternatives(self, request: FixRequest, vuln_type: str) -> List[Dict[str, Any]]:
        """Generate alternative fix strategies."""
        alternatives = []
        
        # Generate alternative strategies
        strategies = [FixStrategy.REFACTOR, FixStrategy.LIBRARY]
        
        for strategy in strategies:
            if strategy != request.strategy:
                try:
                    alt_request = FixRequest(
                        finding=request.finding,
                        file_path=request.file_path,
                        original_code=request.original_code,
                        language=request.language,
                        strategy=strategy,
                        context=request.context
                    )
                    
                    # Quick generation without full validation for alternatives
                    if strategy == FixStrategy.REFACTOR:
                        prompt = self.build_refactor_prompt(alt_request, vuln_type)
                        description = "Best practice refactor with comprehensive security controls"
                    else:
                        prompt = self.build_library_prompt(alt_request, vuln_type)
                        description = "Swap to secure library alternatives"
                    
                    alternatives.append({
                        "strategy": strategy.value,
                        "description": description,
                        "prompt_preview": prompt[:200] + "..." if len(prompt) > 200 else prompt
                    })
                
                except Exception as e:
                    print(f"Error generating alternative {strategy}: {e}")
        
        return alternatives

# Initialize fix engine
fix_engine = SafeFixEngine()

@app.post("/generate-fix", response_model=FixResponse)
async def generate_fix(request: FixRequest):
    """Generate a safe fix for a security finding."""
    return await fix_engine.generate_fix(request)

@app.post("/validate-fix", response_model=FixValidationResponse)
async def validate_fix(request: FixValidationRequest):
    """Validate a generated fix."""
    return await fix_engine.validate_fix(request.code, request.language, request.original_code)

@app.post("/feedback")
async def record_feedback(request: FixFeedbackRequest):
    """Record developer feedback on fixes."""
    # In a real implementation, this would store in a database
    feedback_data = {
        "fix_id": request.fix_id,
        "action": request.action,
        "reason": request.reason,
        "developer_id": request.developer_id,
        "file_path": request.file_path,
        "timestamp": datetime.now().isoformat()
    }
    
    print(f"Fix feedback recorded: {feedback_data}")
    
    # Here you would update the RLHF pipeline
    # For now, just acknowledge
    return {"success": True, "message": "Feedback recorded"}

@app.get("/strategies")
async def get_fix_strategies():
    """Get available fix strategies."""
    return {
        "strategies": [
            {
                "name": "patch",
                "description": "Minimal change - add missing security check",
                "use_case": "When you want the smallest possible fix"
            },
            {
                "name": "refactor",
                "description": "Best practice - rewrite function securely",
                "use_case": "When you want comprehensive security improvements"
            },
            {
                "name": "library",
                "description": "Swap dangerous library for secure one",
                "use_case": "When using outdated or insecure libraries"
            }
        ]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "fix-engine",
        "strategies_available": 3
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8011)
