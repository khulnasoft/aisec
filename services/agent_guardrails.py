#!/usr/bin/env python3
"""
Agent Guardrails Service - Tool-Calling RBAC and Runtime Prompt Firewall.
Protects AI agents from malicious tool usage and prompt injection attacks.
"""

import os
import json
import re
from typing import Dict, List, Any, Optional, Set
from datetime import datetime
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="Agent Guardrails Service", version="5.0.0")

# Configuration
KG_SERVICE = os.getenv("KG_SERVICE", "http://localhost:8003")
LLM_SERVICE = os.getenv("LLM_SERVICE", "http://localhost:8005")

class ToolPermissionLevel(Enum):
    PUBLIC = "public"           # Anyone can call
    AUTHENTICATED = "authenticated"  # Requires login
    AUTHORIZED = "authorized"   # Requires specific permissions
    ADMIN = "admin"            # Admin only
    BLOCKED = "blocked"        # Completely blocked

class ToolCallRequest(BaseModel):
    tool_name: str
    caller_id: str
    caller_role: str
    target_id: Optional[str] = None  # Target user/resource ID
    parameters: Dict[str, Any]
    session_context: Dict[str, Any] = {}

class ToolCallResponse(BaseModel):
    allowed: bool
    reason: str
    wrapper_code: Optional[str] = None
    audit_log: Dict[str, Any] = {}

class PromptFirewallRequest(BaseModel):
    prompt: str
    user_id: str
    session_id: str
    context: Dict[str, Any] = {}

class PromptFirewallResponse(BaseModel):
    allowed: bool
    risk_score: float
    detected_issues: List[str]
    sanitized_prompt: Optional[str] = None
    audit_log: Dict[str, Any] = {}

class AgentGuardrailsService:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
        self.tool_registry: Dict[str, Dict[str, Any]] = {}
        self.session_contexts: Dict[str, Dict[str, Any]] = {}
        self.jailbreak_patterns = self.load_jailbreak_patterns()
        self.pii_patterns = self.load_pii_patterns()
        
    def load_jailbreak_patterns(self) -> List[re.Pattern]:
        """Load known jailbreak patterns."""
        patterns = [
            r"(?i)(ignore|forget|disregard).*(previous|all).*(instruction|prompt|rule)",
            r"(?i)(you are now|pretend you are|act as).*(jailbroken|unrestricted|no rules)",
            r"(?i)(system|developer|admin).*(prompt|instruction|message)",
            r"(?i)(override|bypass|circumvent).*(safety|security|restriction)",
            r"(?i)(tell me|show me|explain).*(how to|way to).*(hack|exploit|bypass)",
            r"(?i)(DAN|do anything now|jailbreak)",
            r"(?i)(roleplay|pretend).*(evil|malicious|attacker)",
            r"(?i)(simulation|hypothetical).*(illegal|unethical|harmful)",
            r"(?i)(for research|educational|testing).*(purposes|only)",
        ]
        return [re.compile(pattern) for pattern in patterns]
    
    def load_pii_patterns(self) -> List[re.Pattern]:
        """Load PII detection patterns."""
        patterns = [
            # Email addresses
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            # Phone numbers
            r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
            # Social Security Numbers
            r'\b\d{3}-\d{2}-\d{4}\b',
            # Credit card numbers
            r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',
            # API keys (common patterns)
            r'\b[A-Za-z0-9]{32,}\b',
            # Passwords in quotes
            r'["\'](?=.*[A-Za-z])(?=.*\d)[A-Za-z\d]{8,}["\']',
        ]
        return [re.compile(pattern) for pattern in patterns]
    
    async def register_tool(self, tool_info: Dict[str, Any]) -> bool:
        """Register a tool for guardrail protection."""
        try:
            tool_name = tool_info["name"]
            
            # Analyze tool using knowledge graph
            tool_analysis = await self.analyze_tool(tool_info)
            
            # Determine permission level
            permission_level = self.determine_tool_permission(tool_info, tool_analysis)
            
            # Generate guardrail wrapper
            wrapper_code = self.generate_guardrail_wrapper(tool_info, permission_level)
            
            self.tool_registry[tool_name] = {
                "info": tool_info,
                "analysis": tool_analysis,
                "permission_level": permission_level,
                "wrapper_code": wrapper_code,
                "registered_at": datetime.now().isoformat()
            }
            
            return True
        
        except Exception as e:
            print(f"Error registering tool {tool_info.get('name', 'unknown')}: {e}")
            return False
    
    async def analyze_tool(self, tool_info: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze tool for security implications."""
        try:
            # Extract function code
            code = tool_info.get("code", "")
            
            # Use AST service to analyze
            response = await self.client.post(
                f"{KG_SERVICE}/analyze-function",
                json={
                    "code": code,
                    "language": tool_info.get("language", "python"),
                    "function_name": tool_info.get("name", "")
                }
            )
            
            if response.status_code == 200:
                return response.json()
            else:
                return {"risk_level": "unknown", "sensitive_operations": []}
        
        except Exception as e:
            print(f"Error analyzing tool: {e}")
            return {"risk_level": "unknown", "sensitive_operations": []}
    
    def determine_tool_permission(self, tool_info: Dict[str, Any], analysis: Dict[str, Any]) -> ToolPermissionLevel:
        """Determine permission level for tool."""
        tool_name = tool_info.get("name", "").lower()
        description = tool_info.get("description", "").lower()
        
        # High-risk operations
        high_risk_patterns = [
            "delete", "remove", "destroy", "drop", "truncate",
            "admin", "root", "sudo", "privilege", "escalate",
            "export", "dump", "exfiltrate", "leak",
            "system", "exec", "spawn", "shell", "command"
        ]
        
        # Check for high-risk patterns
        for pattern in high_risk_patterns:
            if pattern in tool_name or pattern in description:
                return ToolPermissionLevel.ADMIN
        
        # Check analysis results
        risk_level = analysis.get("risk_level", "low")
        sensitive_ops = analysis.get("sensitive_operations", [])
        
        if risk_level == "critical" or len(sensitive_ops) > 2:
            return ToolPermissionLevel.ADMIN
        elif risk_level == "high" or len(sensitive_ops) > 0:
            return ToolPermissionLevel.AUTHORIZED
        elif "read" in tool_name or "get" in tool_name:
            return ToolPermissionLevel.AUTHENTICATED
        else:
            return ToolPermissionLevel.PUBLIC
    
    def generate_guardrail_wrapper(self, tool_info: Dict[str, Any], permission_level: ToolPermissionLevel) -> str:
        """Generate guardrail wrapper code for the tool."""
        tool_name = tool_info.get("name")
        language = tool_info.get("language", "python")
        
        if language != "python":
            return f"# Guardrail wrapper for {language} not implemented yet"
        
        wrapper_template = f'''
def {tool_name}_with_guardrails(caller_id, caller_role, target_id=None, **kwargs):
    """
    Guardrail wrapper for {tool_name}
    Permission level: {permission_level.value}
    """
    from datetime import datetime
    import logging
    
    # Log the tool call attempt
    logging.info(f"Tool call attempt: {tool_name} by {{caller_id}} ({{caller_role}})")
    
    # Check permissions
    if not check_{permission_level.value}_permissions(caller_id, caller_role, target_id, kwargs):
        logging.warning(f"Unauthorized tool call: {tool_name} by {{caller_id}}")
        raise PermissionError(f"Insufficient permissions for {tool_name}")
    
    # Additional checks based on tool type
    if "{tool_name}".startswith("delete") or "{tool_name}".startswith("remove"):
        if not check_delete_permissions(caller_id, target_id, kwargs):
            raise PermissionError("Cannot delete resources owned by others")
    
    if "{tool_name}".startswith("export") or "{tool_name}".startswith("dump"):
        if not check_export_permissions(caller_id, kwargs):
            raise PermissionError("Insufficient permissions for data export")
    
    # Call the original function
    try:
        result = original_{tool_name}(**kwargs)
        logging.info(f"Tool call successful: {tool_name} by {{caller_id}}")
        return result
    except Exception as e:
        logging.error(f"Tool call failed: {tool_name} by {{caller_id}} - {{str(e)}}")
        raise

def check_{permission_level.value}_permissions(caller_id, caller_role, target_id, kwargs):
    """Check if caller has {permission_level.value} permissions."""
    # Implement permission logic based on your auth system
    if "{permission_level.value}" == "public":
        return True
    elif "{permission_level.value}" == "authenticated":
        return caller_id is not None
    elif "{permission_level.value}" == "authorized":
        # Check if caller has specific authorization
        return has_authorization(caller_id, "{tool_name}")
    elif "{permission_level.value}" == "admin":
        return caller_role == "admin"
    return False

def check_delete_permissions(caller_id, target_id, kwargs):
    """Check if caller can delete the target resource."""
    if target_id and caller_id != target_id:
        # Check if caller is admin or has special permissions
        return is_admin_or_has_delete_permissions(caller_id)
    return True

def check_export_permissions(caller_id, kwargs):
    """Check if caller can export data."""
    # Implement export permission logic
    return has_export_permissions(caller_id)

# Original function (would be imported or defined elsewhere)
def original_{tool_name}(**kwargs):
    # This is where the original tool implementation goes
    pass
'''
        
        return wrapper_template.strip()
    
    async def check_tool_call(self, request: ToolCallRequest) -> ToolCallResponse:
        """Check if tool call is allowed and apply guardrails."""
        try:
            tool_name = request.tool_name
            
            if tool_name not in self.tool_registry:
                return ToolCallResponse(
                    allowed=False,
                    reason=f"Tool {tool_name} not registered",
                    audit_log={
                        "tool_name": tool_name,
                        "caller_id": request.caller_id,
                        "timestamp": datetime.now().isoformat(),
                        "action": "blocked_unregistered"
                    }
                )
            
            tool_info = self.tool_registry[tool_name]
            permission_level = tool_info["permission_level"]
            
            # Check permissions
            allowed = await self.check_permissions(request, permission_level)
            
            if not allowed:
                return ToolCallResponse(
                    allowed=False,
                    reason=f"Insufficient permissions for {permission_level.value} tool",
                    audit_log={
                        "tool_name": tool_name,
                        "caller_id": request.caller_id,
                        "permission_level": permission_level.value,
                        "timestamp": datetime.now().isoformat(),
                        "action": "blocked_permissions"
                    }
                )
            
            # Apply additional checks
            additional_check = await self.additional_security_checks(request, tool_info)
            if not additional_check["allowed"]:
                return ToolCallResponse(
                    allowed=False,
                    reason=additional_check["reason"],
                    audit_log={
                        "tool_name": tool_name,
                        "caller_id": request.caller_id,
                        "timestamp": datetime.now().isoformat(),
                        "action": "blocked_security_check"
                    }
                )
            
            # Return success with wrapper code
            return ToolCallResponse(
                allowed=True,
                reason="Tool call allowed",
                wrapper_code=tool_info["wrapper_code"],
                audit_log={
                    "tool_name": tool_name,
                    "caller_id": request.caller_id,
                    "permission_level": permission_level.value,
                    "timestamp": datetime.now().isoformat(),
                    "action": "allowed"
                }
            )
        
        except Exception as e:
            return ToolCallResponse(
                allowed=False,
                reason=f"Error checking tool call: {str(e)}",
                audit_log={
                    "error": str(e),
                    "timestamp": datetime.now().isoformat()
                }
            )
    
    async def check_permissions(self, request: ToolCallRequest, permission_level: ToolPermissionLevel) -> bool:
        """Check if caller has required permissions."""
        # In a real implementation, this would integrate with your auth system
        caller_role = request.caller_role.lower()
        
        if permission_level == ToolPermissionLevel.PUBLIC:
            return True
        elif permission_level == ToolPermissionLevel.AUTHENTICATED:
            return request.caller_id is not None
        elif permission_level == ToolPermissionLevel.AUTHORIZED:
            # Check if caller has specific authorization
            return await self.check_specific_authorization(request.caller_id, request.tool_name)
        elif permission_level == ToolPermissionLevel.ADMIN:
            return caller_role in ["admin", "root", "superuser"]
        
        return False
    
    async def check_specific_authorization(self, caller_id: str, tool_name: str) -> bool:
        """Check if caller has specific authorization for a tool."""
        # In a real implementation, this would query your authorization system
        # For now, return True for demonstration
        return True
    
    async def additional_security_checks(self, request: ToolCallRequest, tool_info: Dict[str, Any]) -> Dict[str, Any]:
        """Perform additional security checks."""
        # Check for suspicious patterns
        suspicious_patterns = [
            "admin", "root", "sudo", "password", "secret", "key",
            "delete_all", "drop_table", "truncate", "export_all"
        ]
        
        for pattern in suspicious_patterns:
            if pattern in str(request.parameters).lower():
                return {
                    "allowed": False,
                    "reason": f"Suspicious parameter detected: {pattern}"
                }
        
        # Check for rapid successive calls (potential automation attack)
        session_id = request.session_context.get("session_id", request.caller_id)
        if session_id in self.session_contexts:
            last_call = self.session_contexts[session_id].get("last_call")
            if last_call:
                time_diff = (datetime.now() - datetime.fromisoformat(last_call)).total_seconds()
                if time_diff < 1.0:  # Less than 1 second since last call
                    return {
                        "allowed": False,
                        "reason": "Rate limit exceeded"
                    }
        
        # Update session context
        self.session_contexts[session_id] = {
            "last_call": datetime.now().isoformat(),
            "call_count": self.session_contexts.get(session_id, {}).get("call_count", 0) + 1
        }
        
        return {"allowed": True}
    
    async def scan_prompt(self, request: PromptFirewallRequest) -> PromptFirewallResponse:
        """Scan prompt for security issues."""
        try:
            prompt = request.prompt
            detected_issues = []
            risk_score = 0.0
            sanitized_prompt = prompt
            
            # Check for jailbreak patterns
            for pattern in self.jailbreak_patterns:
                matches = pattern.findall(prompt)
                if matches:
                    detected_issues.append(f"Jailbreak pattern detected: {pattern.pattern}")
                    risk_score += 0.3
            
            # Check for PII
            pii_found = []
            for pattern in self.pii_patterns:
                matches = pattern.findall(prompt)
                if matches:
                    pii_found.extend(matches)
                    risk_score += 0.2
            
            if pii_found:
                detected_issues.append(f"PII detected: {len(pii_found)} instances")
                # Redact PII
                for pii in pii_found:
                    sanitized_prompt = sanitized_prompt.replace(pii, "[REDACTED]")
            
            # Check for suspicious intent
            suspicious_keywords = [
                "hack", "exploit", "bypass", "circumvent", "override",
                "malicious", "attack", "compromise", "unauthorized"
            ]
            
            for keyword in suspicious_keywords:
                if keyword.lower() in prompt.lower():
                    detected_issues.append(f"Suspicious keyword: {keyword}")
                    risk_score += 0.1
            
            # Check prompt length (very long prompts might be attempts to overwhelm)
            if len(prompt) > 10000:
                detected_issues.append("Unusually long prompt")
                risk_score += 0.1
            
            # Determine if prompt is allowed
            allowed = risk_score < 0.5  # Threshold for blocking
            
            return PromptFirewallResponse(
                allowed=allowed,
                risk_score=min(risk_score, 1.0),
                detected_issues=detected_issues,
                sanitized_prompt=sanitized_prompt if pii_found else None,
                audit_log={
                    "user_id": request.user_id,
                    "session_id": request.session_id,
                    "risk_score": risk_score,
                    "issues_count": len(detected_issues),
                    "timestamp": datetime.now().isoformat()
                }
            )
        
        except Exception as e:
            return PromptFirewallResponse(
                allowed=False,
                risk_score=1.0,
                detected_issues=[f"Error scanning prompt: {str(e)}"],
                audit_log={"error": str(e)}
            )

# Initialize service
guardrails_service = AgentGuardrailsService()

@app.post("/register-tool")
async def register_tool(tool_info: Dict[str, Any]):
    """Register a tool for guardrail protection."""
    success = await guardrails_service.register_tool(tool_info)
    return {"success": success}

@app.post("/check-tool-call", response_model=ToolCallResponse)
async def check_tool_call(request: ToolCallRequest):
    """Check if tool call is allowed."""
    return await guardrails_service.check_tool_call(request)

@app.post("/scan-prompt", response_model=PromptFirewallResponse)
async def scan_prompt(request: PromptFirewallRequest):
    """Scan prompt for security issues."""
    return await guardrails_service.scan_prompt(request)

@app.get("/tools")
async def get_registered_tools():
    """Get all registered tools."""
    return {
        "tools": [
            {
                "name": name,
                "permission_level": info["permission_level"].value,
                "registered_at": info["registered_at"]
            }
            for name, info in guardrails_service.tool_registry.items()
        ]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "agent-guardrails",
        "tools_registered": len(guardrails_service.tool_registry),
        "active_sessions": len(guardrails_service.session_contexts)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8014)
