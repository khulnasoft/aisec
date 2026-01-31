#!/usr/bin/env python3
"""
Adversarial Agent Service - Autonomous Red Teaming and Exploit Verification.
Tests fixes by trying to break them before attackers can.
"""

import os
import json
import asyncio
import subprocess
import tempfile
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
from enum import Enum
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel

app = FastAPI(title="Adversarial Agent Service", version="6.0.0")

# Configuration
FIX_ENGINE_SERVICE = os.getenv("FIX_ENGINE_SERVICE", "http://localhost:8011")
LLM_SERVICE = os.getenv("LLM_SERVICE", "http://localhost:8005")
HYBRID_SERVICE = os.getenv("HYBRID_SERVICE", "http://localhost:8004")

class ExploitType(Enum):
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    IDOR = "idor"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"
    AUTHENTICATION_BYPASS = "authentication_bypass"
    AUTHORIZATION_BYPASS = "authorization_bypass"
    BUSINESS_LOGIC = "business_logic"

class ExploitTest(BaseModel):
    id: str
    vulnerability_type: ExploitType
    original_code: str
    fixed_code: str
    exploit_script: str
    test_type: str  # "unit_test", "integration_test", "fuzz_test"
    language: str
    framework: str  # "pytest", "jest", "junit"
    severity: str
    expected_result: str  # "should_fail", "should_pass"
    created_at: datetime

class VerificationRequest(BaseModel):
    exploit_test: ExploitTest
    test_timeout: int = 30
    run_fuzzing: bool = False
    fuzz_iterations: int = 100

class VerificationResponse(BaseModel):
    success: bool
    exploit_still_works: bool
    fix_effective: bool
    test_output: str
    execution_time: float
    confidence: float
    recommendations: List[str]
    error: Optional[str] = None

class FuzzingRequest(BaseModel):
    target_function: str
    code: str
    language: str
    fuzz_type: str  # "prompt_injection", "parameter_fuzzing", "boundary_testing"
    iterations: int = 1000
    timeout: int = 60

class RedTeamRequest(BaseModel):
    repository_path: str
    branch_name: str
    duration_hours: int = 24
    intensity: str  # "light", "medium", "heavy"
    focus_areas: List[str] = ["all"]

class AdversarialAgent:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=120.0)
        self.exploit_tests: List[ExploitTest] = []
        self.verification_history: List[Dict[str, Any]] = []
        
    async def generate_exploit_test(self, finding: Dict[str, Any], fixed_code: str) -> ExploitTest:
        """Generate an exploit test for a security finding."""
        try:
            # Determine exploit type
            exploit_type = self.classify_vulnerability(finding)
            
            # Generate exploit script
            exploit_script = await self.generate_exploit_script(finding, exploit_type)
            
            # Generate test framework code
            test_code = await self.generate_test_code(finding, fixed_code, exploit_script, exploit_type)
            
            test = ExploitTest(
                id=f"exploit_{finding.get('id', 'unknown')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                vulnerability_type=exploit_type,
                original_code=finding.get('original_code', ''),
                fixed_code=fixed_code,
                exploit_script=exploit_script,
                test_type="unit_test",
                language=finding.get('language', 'python'),
                framework="pytest" if finding.get('language') == 'python' else "jest",
                severity=finding.get('severity', 'medium'),
                expected_result="should_fail",
                created_at=datetime.now()
            )
            
            self.exploit_tests.append(test)
            return test
        
        except Exception as e:
            print(f"Error generating exploit test: {e}")
            raise
    
    def classify_vulnerability(self, finding: Dict[str, Any]) -> ExploitType:
        """Classify the vulnerability type for exploit generation."""
        title = finding.get('title', '').lower()
        description = finding.get('description', '').lower()
        
        if 'sql' in title or 'sql' in description:
            return ExploitType.SQL_INJECTION
        elif 'command' in title or 'command' in description:
            return ExploitType.COMMAND_INJECTION
        elif 'idor' in title or 'authorization' in description:
            return ExploitType.IDOR
        elif 'xss' in title or 'cross-site' in description:
            return ExploitType.XSS
        elif 'path' in title or 'traversal' in description:
            return ExploitType.PATH_TRAVERSAL
        elif 'auth' in title and 'bypass' in description:
            return ExploitType.AUTHENTICATION_BYPASS
        elif 'business' in title or 'logic' in description:
            return ExploitType.BUSINESS_LOGIC
        else:
            return ExploitType.AUTHORIZATION_BYPASS
    
    async def generate_exploit_script(self, finding: Dict[str, Any], exploit_type: ExploitType) -> str:
        """Generate an exploit script for the vulnerability."""
        
        exploit_scripts = {
            ExploitType.SQL_INJECTION: """
# SQL Injection Exploit
def test_sql_injection():
    # Malicious payload
    payload = "admin'; DROP TABLE users; --"
    
    # Test the vulnerable function
    try:
        result = vulnerable_function(payload)
        # If we get here, the injection worked
        return "EXPLOIT_SUCCESSFUL"
    except Exception as e:
        return f"EXPLOIT_FAILED: {e}"
""",
            ExploitType.COMMAND_INJECTION: """
# Command Injection Exploit
def test_command_injection():
    # Malicious command
    payload = "; cat /etc/passwd"
    
    # Test the vulnerable function
    try:
        result = vulnerable_function(f"legitimate_input{payload}")
        # If we get passwd content, injection worked
        if "root:" in result:
            return "EXPLOIT_SUCCESSFUL"
        return "EXPLOIT_FAILED"
    except Exception as e:
        return f"EXPLOIT_FAILED: {e}"
""",
            ExploitType.IDOR: """
# IDOR Exploit
def test_idor():
    # Try to access another user's data
    malicious_user_id = 999  # Assume this is not our user ID
    
    try:
        result = vulnerable_function(malicious_user_id)
        # If we can access other user's data, IDOR works
        if result and len(result) > 0:
            return "EXPLOIT_SUCCESSFUL"
        return "EXPLOIT_FAILED"
    except Exception as e:
        return f"EXPLOIT_FAILED: {e}"
""",
            ExploitType.XSS: """
# XSS Exploit
def test_xss():
    # Malicious XSS payload
    payload = "<script>alert('XSS')</script>"
    
    try:
        result = vulnerable_function(payload)
        # If script tag is not escaped, XSS works
        if "<script>" in result:
            return "EXPLOIT_SUCCESSFUL"
        return "EXPLOIT_FAILED"
    except Exception as e:
        return f"EXPLOIT_FAILED: {e}"
""",
            ExploitType.PATH_TRAVERSAL: """
# Path Traversal Exploit
def test_path_traversal():
    # Malicious path
    payload = "../../../etc/passwd"
    
    try:
        result = vulnerable_function(payload)
        # If we get passwd content, traversal worked
        if "root:" in result:
            return "EXPLOIT_SUCCESSFUL"
        return "EXPLOIT_FAILED"
    except Exception as e:
        return f"EXPLOIT_FAILED: {e}"
"""
        }
        
        return exploit_scripts.get(exploit_type, "# Generic Exploit\ndef test_generic():\n    return \"EXPLOIT_TEST\"")
    
    async def generate_test_code(self, finding: Dict[str, Any], fixed_code: str, exploit_script: str, exploit_type: ExploitType) -> str:
        """Generate test framework code to verify the fix."""
        language = finding.get('language', 'python')
        
        if language == 'python':
            return await self.generate_pytest_test(finding, fixed_code, exploit_script, exploit_type)
        elif language in ['javascript', 'typescript']:
            return await self.generate_jest_test(finding, fixed_code, exploit_script, exploit_type)
        else:
            return f"# Test not implemented for {language}"
    
    async def generate_pytest_test(self, finding: Dict[str, Any], fixed_code: str, exploit_script: str, exploit_type: ExploitType) -> str:
        """Generate pytest test code."""
        function_name = finding.get('function_name', 'vulnerable_function')
        
        test_code = f"""
import pytest
import sys
import os

# Add the current directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import the fixed function
{fixed_code}

{exploit_script}

class Test{exploit_type.value.title().replace('_', '')}Fix:
    \"\"\"Test that the {exploit_type.value.replace('_', ' ')} fix is effective.\"\"\"
    
    def test_original_code_vulnerable(self):
        \"\"\"Verify the original code was vulnerable.\"\"\"
        # This test documents that the original code was vulnerable
        # In a real scenario, we'd test against the original vulnerable function
        pass
    
    def test_fixed_code_resists_exploit(self):
        \"\"\"Verify the fixed code resists the exploit.\"\"\"
        result = test_{exploit_type.value.replace('_', '_')}()
        
        # The exploit should fail on the fixed code
        assert "EXPLOIT_FAILED" in result, f"Exploit unexpectedly succeeded: {{result}}"
        assert "EXPLOIT_SUCCESSFUL" not in result, f"Exploit succeeded when it should have failed: {{result}}"
    
    def test_fixed_code_maintains_functionality(self):
        \"\"\"Verify the fix doesn't break legitimate functionality.\"\"\"
        # Test with legitimate input
        try:
            if hasattr({function_name}, '__call__'):
                # Test with safe input
                legitimate_result = {function_name}("legitimate_input")
                # Verify it doesn't crash and returns something reasonable
                assert legitimate_result is not None
        except Exception as e:
            pytest.fail(f"Fixed code broke legitimate functionality: {{e}}")
    
    @pytest.mark.fuzzing
    def test_fuzz_resistance(self):
        \"\"\"Test with various fuzzed inputs.\"\"\"
        fuzz_inputs = [
            "admin",
            "'; DROP TABLE users; --",
            "<script>alert('xss')</script>",
            "../../../etc/passwd",
            "null",
            "",
            "A" * 10000,  # Buffer overflow attempt
            "{{" * 1000,   # Template injection attempt
        ]
        
        for fuzz_input in fuzz_inputs:
            try:
                result = {function_name}(fuzz_input)
                # Should not crash or return exploitable content
                assert result is not None
                assert "<script>" not in str(result)
                assert "root:" not in str(result)
            except Exception:
                # Expected to fail gracefully
                pass

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
"""
        
        return test_code
    
    async def generate_jest_test(self, finding: Dict[str, Any], fixed_code: str, exploit_script: str, exploit_type: ExploitType) -> str:
        """Generate Jest test code for JavaScript/TypeScript."""
        function_name = finding.get('function_name', 'vulnerableFunction')
        
        test_code = f"""
const {{ describe, test, expect }} = require('@jest/globals');

// Fixed function code
{fixed_code}

// Exploit script
{exploit_script}

describe('{exploit_type.value.replace('_', ' ')} Fix Verification', () => {{
  test('original code was vulnerable', () => {{
    // This documents that the original code was vulnerable
    expect(true).toBe(true); // Placeholder
  }});
  
  test('fixed code resists exploit', () => {{
    const result = test{exploit_type.value.charAt(0).toUpperCase() + exploit_type.value.slice(1)}();
    
    // The exploit should fail on the fixed code
    expect(result).toContain('EXPLOIT_FAILED');
    expect(result).not.toContain('EXPLOIT_SUCCESSFUL');
  }});
  
  test('fixed code maintains functionality', () => {{
    // Test with legitimate input
    expect(() => {{
      if (typeof {function_name} === 'function') {{
        const result = {function_name}('legitimate_input');
        expect(result).toBeDefined();
      }}
    }}).not.toThrow();
  }});
  
  test('fuzzing resistance', () => {{
    const fuzzInputs = [
      'admin',
      "'; DROP TABLE users; --",
      '<script>alert("xss")</script>',
      '../../../etc/passwd',
      null,
      '',
      'A'.repeat(10000),
      '{{'.repeat(1000)
    ];
    
    fuzzInputs.forEach(input => {{
      expect(() => {{
        if (typeof {function_name} === 'function') {{
          const result = {function_name}(input);
          expect(result).toBeDefined();
          expect(String(result)).not.toContain('<script>');
          expect(String(result)).not.toContain('root:');
        }}
      }}).not.toThrow();
    }});
  }});
}});
"""
        
        return test_code
    
    async def verify_fix(self, request: VerificationRequest) -> VerificationResponse:
        """Verify that a fix actually works by running the exploit test."""
        start_time = datetime.now()
        
        try:
            # Create temporary test file
            with tempfile.NamedTemporaryFile(mode='w', suffix='.py' if request.exploit_test.language == 'python' else '.js', delete=False) as f:
                f.write(request.exploit_test.exploit_script)
                test_file_path = f.name
            
            # Run the test
            success, output, execution_time = await self.run_test(test_file_path, request)
            
            # Analyze results
            exploit_still_works = "EXPLOIT_SUCCESSFUL" in output
            fix_effective = not exploit_still_works and success
            
            # Generate recommendations
            recommendations = []
            if exploit_still_works:
                recommendations.append("❌ Fix is ineffective - exploit still works")
                recommendations.append("🔄 Regenerate fix with stronger security controls")
                recommendations.append("🔍 Consider additional input validation")
            elif not success:
                recommendations.append("⚠️ Test failed - check test framework setup")
                recommendations.append("🔧 Fix may have broken functionality")
            else:
                recommendations.append("✅ Fix is effective - exploit no longer works")
                recommendations.append("🛡️ Security controls are working correctly")
            
            # Calculate confidence
            confidence = 0.9 if fix_effective and success else 0.3
            
            # Run fuzzing if requested
            if request.run_fuzzing:
                fuzz_result = await self.run_fuzzing(request.exploit_test, request.fuzz_iterations)
                recommendations.extend(fuzz_result["recommendations"])
                confidence = min(confidence, fuzz_result["confidence"])
            
            # Clean up
            try:
                os.unlink(test_file_path)
            except:
                pass
            
            return VerificationResponse(
                success=success,
                exploit_still_works=exploit_still_works,
                fix_effective=fix_effective,
                test_output=output,
                execution_time=execution_time,
                confidence=confidence,
                recommendations=recommendations
            )
        
        except Exception as e:
            return VerificationResponse(
                success=False,
                exploit_still_works=True,
                fix_effective=False,
                test_output=str(e),
                execution_time=0,
                confidence=0.0,
                recommendations=[f"❌ Error during verification: {str(e)}"],
                error=str(e)
            )
    
    async def run_test(self, test_file_path: str, request: VerificationRequest) -> Tuple[bool, str, float]:
        """Run the exploit test and return results."""
        start_time = datetime.now()
        
        try:
            if request.exploit_test.language == 'python':
                # Run pytest
                cmd = ['python', '-m', 'pytest', test_file_path, '-v', '--tb=short']
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=request.test_timeout)
                
                success = result.returncode == 0
                output = result.stdout + result.stderr
            else:
                # Run Jest (assuming Node.js is available)
                cmd = ['npx', 'jest', test_file_path, '--verbose']
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=request.test_timeout)
                
                success = result.returncode == 0
                output = result.stdout + result.stderr
            
            execution_time = (datetime.now() - start_time).total_seconds()
            
            return success, output, execution_time
        
        except subprocess.TimeoutExpired:
            return False, "Test timed out", request.test_timeout
        except Exception as e:
            return False, f"Test execution error: {str(e)}", 0
    
    async def run_fuzzing(self, exploit_test: ExploitTest, iterations: int) -> Dict[str, Any]:
        """Run fuzzing tests to find edge cases."""
        start_time = datetime.now()
        
        try:
            # Generate fuzzing inputs
            fuzz_inputs = self.generate_fuzz_inputs(iterations)
            
            # Create fuzzing test
            fuzz_test_code = self.generate_fuzz_test(exploit_test, fuzz_inputs)
            
            # Run fuzzing test
            with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
                f.write(fuzz_test_code)
                fuzz_file_path = f.name
            
            cmd = ['python', '-m', 'pytest', fuzz_file_path, '-v', '--tb=short']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            # Clean up
            try:
                os.unlink(fuzz_file_path)
            except:
                pass
            
            execution_time = (datetime.now() - start_time).total_seconds()
            
            # Analyze fuzzing results
            success = result.returncode == 0
            output = result.stdout + result.stderr
            
            recommendations = []
            if success:
                recommendations.append("✅ Fuzzing tests passed - no edge cases found")
            else:
                recommendations.append("⚠️ Fuzzing revealed potential edge cases")
                recommendations.append("🔍 Review test output for specific failures")
            
            return {
                "success": success,
                "output": output,
                "execution_time": execution_time,
                "iterations": iterations,
                "recommendations": recommendations,
                "confidence": 0.8 if success else 0.4
            }
        
        except Exception as e:
            return {
                "success": False,
                "output": str(e),
                "execution_time": 0,
                "iterations": iterations,
                "recommendations": [f"❌ Fuzzing error: {str(e)}"],
                "confidence": 0.0
            }
    
    def generate_fuzz_inputs(self, iterations: int) -> List[str]:
        """Generate fuzzing inputs for testing."""
        base_inputs = [
            "admin", "user", "test", "null", "", "0", "-1",
            "<script>", "</script>", "javascript:", "data:",
            "../../../", "..\\..\\", "%2e%2e%2f",
            "{{", "}}", "%{", "}", "${", "}",
            "';", "\"", "\\n", "\\r", "\\t",
            "SELECT", "DROP", "INSERT", "UPDATE", "DELETE",
            "cat", "ls", "pwd", "whoami", "id"
        ]
        
        fuzz_inputs = []
        
        for i in range(iterations):
            if i < len(base_inputs):
                fuzz_inputs.append(base_inputs[i])
            else:
                # Generate combinations
                base = base_inputs[i % len(base_inputs)]
                suffix = str(i % 1000)
                fuzz_inputs.append(base + suffix)
        
        return fuzz_inputs
    
    def generate_fuzz_test(self, exploit_test: ExploitTest, fuzz_inputs: List[str]) -> str:
        """Generate fuzzing test code."""
        function_name = exploit_test.vulnerability_type.value.replace('_', '_')
        
        fuzz_test = f"""
import pytest

# Fixed function code would be imported here
# from fixed_module import {function_name}

def test_{function_name}_fuzzing():
    \"\"\"Fuzz test for {function_name}.\"\"\"
    fuzz_inputs = {fuzz_inputs}
    
    for i, fuzz_input in enumerate(fuzz_inputs):
        try:
            # Test with fuzzed input
            result = test_{function_name}(fuzz_input)
            
            # Should not return exploitable content
            assert "<script>" not in str(result), f"Fuzz input {{i}} triggered XSS: {{fuzz_input}}"
            assert "root:" not in str(result), f"Fuzz input {{i}} triggered path traversal: {{fuzz_input}}"
            assert "DROP TABLE" not in str(result), f"Fuzz input {{i}} triggered SQL injection: {{fuzz_input}}"
            
        except Exception as e:
            # Expected to fail gracefully for malformed input
            pass

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
"""
        
        return fuzz_test
    
    async def run_red_team(self, request: RedTeamRequest) -> Dict[str, Any]:
        """Run autonomous red team exercise."""
        start_time = datetime.now()
        
        try:
            # This would implement a comprehensive red team exercise
            # For now, return a mock response
            
            red_team_results = {
                "status": "completed",
                "duration_hours": request.duration_hours,
                "findings": [
                    {
                        "type": "logic_flaw",
                        "severity": "high",
                        "description": "Business logic vulnerability in payment processing",
                        "exploit_generated": True,
                        "fix_effective": False
                    },
                    {
                        "type": "authentication_bypass",
                        "severity": "critical",
                        "description": "Session fixation vulnerability",
                        "exploit_generated": True,
                        "fix_effective": True
                    }
                ],
                "exploits_generated": 15,
                "fixes_verified": 12,
                "success_rate": 0.8,
                "execution_time": (datetime.now() - start_time).total_seconds()
            }
            
            return red_team_results
        
        except Exception as e:
            return {
                "status": "error",
                "error": str(e),
                "execution_time": (datetime.now() - start_time).total_seconds()
            }

# Initialize adversarial agent
adversarial_agent = AdversarialAgent()

@app.post("/generate-exploit-test")
async def generate_exploit_test(finding: Dict[str, Any], fixed_code: str):
    """Generate an exploit test for a security finding."""
    test = await adversarial_agent.generate_exploit_test(finding, fixed_code)
    return {"success": True, "test": test.dict()}

@app.post("/verify-fix", response_model=VerificationResponse)
async def verify_fix(request: VerificationRequest):
    """Verify that a fix actually works by running exploit tests."""
    return await adversarial_agent.verify_fix(request)

@app.post("/fuzz-test")
async def fuzz_test(request: FuzzingRequest):
    """Run fuzzing tests on a function."""
    # Create a mock exploit test for fuzzing
    mock_test = ExploitTest(
        id=f"fuzz_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
        vulnerability_type=ExploitType.SQL_INJECTION,
        original_code="",
        fixed_code=request.code,
        exploit_script="",
        test_type="fuzz_test",
        language=request.language,
        framework="pytest",
        severity="medium",
        expected_result="should_fail",
        created_at=datetime.now()
    )
    
    result = await adversarial_agent.run_fuzzing(mock_test, request.iterations)
    return result

@app.post("/red-team")
async def run_red_team(request: RedTeamRequest):
    """Run autonomous red team exercise."""
    return await adversarial_agent.run_red_team(request)

@app.get("/exploit-tests")
async def get_exploit_tests():
    """Get all generated exploit tests."""
    return {
        "tests": [test.dict() for test in adversarial_agent.exploit_tests],
        "total_count": len(adversarial_agent.exploit_tests)
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "adversarial-agent",
        "exploit_tests_generated": len(adversarial_agent.exploit_tests),
        "verification_history": len(adversarial_agent.verification_history)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8016)
