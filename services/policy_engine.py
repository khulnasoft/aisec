#!/usr/bin/env python3
"""
Policy-as-Code Engine - Enforces security policies based on risk scores and context.
Evaluates findings against aisec.yaml policies and makes autonomous triage decisions.
"""

import os
import yaml
import json
from typing import Dict, List, Any, Optional, Union
from datetime import datetime
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, validator

app = FastAPI(title="Policy Engine Service", version="3.0.0")

class PolicyAction(Enum):
    BLOCK = "BLOCK"
    WARN = "WARN"
    NOTIFY_ONLY = "NOTIFY_ONLY"
    IGNORE = "IGNORE"

class PolicyCondition(BaseModel):
    field: str  # e.g., "risk_level", "data_sensitivity", "reachability"
    operator: str  # e.g., "==", "!=", ">", "<", "in", "contains"
    value: Union[str, int, float, bool, List[str]]

class PolicyRule(BaseModel):
    name: str
    description: str
    if_conditions: List[PolicyCondition]
    then_action: PolicyAction
    priority: int = 100  # Lower number = higher priority
    enabled: bool = True

class PolicyEvaluation(BaseModel):
    rule_name: str
    action: PolicyAction
    matched: bool
    reasoning: str

class PolicyRequest(BaseModel):
    finding: Dict[str, Any]
    risk_score: Dict[str, Any]
    file_path: str
    repository_context: Dict[str, Any] = {}
    policy_config: Optional[str] = None  # Custom policy YAML

class PolicyResponse(BaseModel):
    final_action: PolicyAction
    applied_rules: List[PolicyEvaluation]
    should_block_pr: bool
    reasoning: str
    policy_version: str
    success: bool
    error: Optional[str] = None

class PolicyEngine:
    def __init__(self):
        self.default_policies = self.load_default_policies()
        self.client = httpx.AsyncClient(timeout=30.0)
    
    def load_default_policies(self) -> List[PolicyRule]:
        """Load default security policies."""
        return [
            PolicyRule(
                name="Protect Restricted Data",
                description="Block any access to restricted/sensitive data without proper controls",
                if_conditions=[
                    PolicyCondition(field="data_sensitivity", operator="==", value="restricted"),
                    PolicyCondition(field="reachability", operator=">", value=0.5),
                ],
                then_action=PolicyAction.BLOCK,
                priority=10
            ),
            PolicyRule(
                name="Critical Risk Blocker",
                description="Block any critical risk findings",
                if_conditions=[
                    PolicyCondition(field="risk_level", operator="==", value="critical"),
                ],
                then_action=PolicyAction.BLOCK,
                priority=20
            ),
            PolicyRule(
                name="AI Generated High Risk",
                description="Block high-risk findings from AI-generated code",
                if_conditions=[
                    PolicyCondition(field="sources", operator="contains", value="ai_generated"),
                    PolicyCondition(field="risk_level", operator="in", value=["high", "critical"]),
                ],
                then_action=PolicyAction.BLOCK,
                priority=30
            ),
            PolicyRule(
                name="Public API High Risk",
                description="Block high-risk vulnerabilities in public APIs",
                if_conditions=[
                    PolicyCondition(field="reachability", operator=">", value=0.7),
                    PolicyCondition(field="risk_level", operator="in", value=["high", "critical"]),
                ],
                then_action=PolicyAction.BLOCK,
                priority=25
            ),
            PolicyRule(
                name="Payment Data Protection",
                description="Block any issues with payment/financial data",
                if_conditions=[
                    PolicyCondition(field="sensitive_patterns", operator="contains", value="payment"),
                    PolicyCondition(field="risk_level", operator="in", value=["medium", "high", "critical"]),
                ],
                then_action=PolicyAction.BLOCK,
                priority=15
            ),
            PolicyRule(
                name="Experimental Code Leniency",
                description="Be lenient with experimental/sandbox repositories",
                if_conditions=[
                    PolicyCondition(field="repository_name", operator="contains", value="sandbox"),
                    PolicyCondition(field="repository_name", operator="contains", value="experimental"),
                ],
                then_action=PolicyAction.NOTIFY_ONLY,
                priority=5
            ),
            PolicyRule(
                name="High Confidence Medium Risk",
                description="Warn on high-confidence medium-risk findings",
                if_conditions=[
                    PolicyCondition(field="confidence", operator=">", value=0.8),
                    PolicyCondition(field="risk_level", operator="==", value="medium"),
                    PolicyCondition(field="reachability", operator=">", value=0.3),
                ],
                then_action=PolicyAction.WARN,
                priority=40
            ),
            PolicyRule(
                name="Low Risk Ignore",
                description="Ignore low-risk findings in internal code",
                if_conditions=[
                    PolicyCondition(field="risk_level", operator="==", value="low"),
                    PolicyCondition(field="reachability", operator="<", value=0.5),
                ],
                then_action=PolicyAction.IGNORE,
                priority=50
            ),
            PolicyRule(
                name="Test Code Exception",
                description="Ignore findings in test files",
                if_conditions=[
                    PolicyCondition(field="file_path", operator="contains", value="test_"),
                    PolicyCondition(field="file_path", operator="contains", value="/test/"),
                    PolicyCondition(field="file_path", operator="endswith", value="_test.py"),
                ],
                then_action=PolicyAction.IGNORE,
                priority=1
            ),
            PolicyRule(
                name="Default High Risk Warning",
                description="Default policy for high-risk findings",
                if_conditions=[
                    PolicyCondition(field="risk_level", operator="in", value=["high", "critical"]),
                ],
                then_action=PolicyAction.WARN,
                priority=90
            ),
            PolicyRule(
                name="Default Medium Risk Notify",
                description="Default policy for medium-risk findings",
                if_conditions=[
                    PolicyCondition(field="risk_level", operator="==", value="medium"),
                ],
                then_action=PolicyAction.NOTIFY_ONLY,
                priority=95
            )
        ]
    
    async def evaluate_policies(self, request: PolicyRequest) -> PolicyResponse:
        """Evaluate finding against all applicable policies."""
        try:
            # Load custom policies if provided
            policies = self.default_policies
            if request.policy_config:
                custom_policies = self.parse_custom_policies(request.policy_config)
                policies.extend(custom_policies)
            
            # Sort by priority (lower number = higher priority)
            policies.sort(key=lambda p: p.priority)
            
            # Prepare evaluation context
            context = self.build_evaluation_context(request)
            
            # Evaluate each policy
            applied_rules = []
            final_action = PolicyAction.NOTIFY_ONLY  # Default action
            
            for policy in policies:
                if not policy.enabled:
                    continue
                
                evaluation = await self.evaluate_policy(policy, context)
                applied_rules.append(evaluation)
                
                if evaluation.matched:
                    final_action = evaluation.action
                    # For BLOCK actions, we can stop early (highest priority)
                    if evaluation.action == PolicyAction.BLOCK:
                        break
            
            # Determine if PR should be blocked
            should_block_pr = final_action in [PolicyAction.BLOCK]
            
            # Generate reasoning
            reasoning = self.generate_reasoning(applied_rules, final_action, context)
            
            return PolicyResponse(
                final_action=final_action,
                applied_rules=applied_rules,
                should_block_pr=should_block_pr,
                reasoning=reasoning,
                policy_version="3.0.0",
                success=True
            )
        
        except Exception as e:
            return PolicyResponse(
                final_action=PolicyAction.WARN,
                applied_rules=[],
                should_block_pr=False,
                reasoning=f"Policy evaluation failed: {str(e)}",
                policy_version="3.0.0",
                success=False,
                error=str(e)
            )
    
    def parse_custom_policies(self, policy_config: str) -> List[PolicyRule]:
        """Parse custom policy configuration from YAML."""
        try:
            config = yaml.safe_load(policy_config)
            custom_rules = []
            
            for policy_data in config.get("policies", []):
                # Convert conditions
                conditions = []
                for cond_data in policy_data.get("if", []):
                    # Parse "field operator value" format
                    if isinstance(cond_data, str):
                        parts = cond_data.split()
                        if len(parts) >= 3:
                            field = parts[0]
                            operator = parts[1]
                            value = " ".join(parts[2:])
                            
                            # Try to parse value as appropriate type
                            if value.lower() in ["true", "false"]:
                                value = value.lower() == "true"
                            elif value.isdigit():
                                value = int(value)
                            elif value.replace(".", "").isdigit():
                                value = float(value)
                            elif value.startswith("[") and value.endswith("]"):
                                value = value[1:-1].split(",")
                                value = [v.strip().strip('"\'') for v in value]
                            
                            conditions.append(PolicyCondition(
                                field=field,
                                operator=operator,
                                value=value
                            ))
                
                # Parse action
                action_str = policy_data.get("then", "NOTIFY_ONLY").upper()
                action = PolicyAction(action_str) if action_str in [a.value for a in PolicyAction] else PolicyAction.NOTIFY_ONLY
                
                custom_rules.append(PolicyRule(
                    name=policy_data.get("name", "Custom Rule"),
                    description=policy_data.get("description", ""),
                    if_conditions=conditions,
                    then_action=action,
                    priority=policy_data.get("priority", 100),
                    enabled=policy_data.get("enabled", True)
                ))
            
            return custom_rules
        
        except Exception as e:
            print(f"Error parsing custom policies: {e}")
            return []
    
    def build_evaluation_context(self, request: PolicyRequest) -> Dict[str, Any]:
        """Build context dictionary for policy evaluation."""
        context = {
            "finding": request.finding,
            "risk_score": request.risk_score,
            "file_path": request.file_path,
            "repository_context": request.repository_context,
        }
        
        # Extract commonly used fields for easy access
        risk_data = request.risk_score.get("risk_score", {})
        context.update({
            "risk_level": risk_data.get("risk_level", "low"),
            "overall_score": risk_data.get("overall_score", 0),
            "confidence": risk_data.get("factors", {}).get("confidence", 0),
            "reachability": risk_data.get("factors", {}).get("reachability", 0),
            "sensitivity": risk_data.get("factors", {}).get("sensitivity", 0),
            "data_sensitivity": self.map_sensitivity_to_level(risk_data.get("factors", {}).get("sensitivity", 0)),
            "sources": request.finding.get("sources", []),
            "repository_name": request.repository_context.get("name", ""),
            "environment": request.repository_context.get("environment", "development"),
            "sensitive_patterns": self.extract_sensitive_patterns(request.finding)
        })
        
        return context
    
    def map_sensitivity_to_level(self, sensitivity_value: float) -> str:
        """Map numeric sensitivity to level string."""
        if sensitivity_value >= 0.8:
            return "restricted"
        elif sensitivity_value >= 0.5:
            return "confidential"
        elif sensitivity_value >= 0.3:
            return "internal"
        else:
            return "public"
    
    def extract_sensitive_patterns(self, finding: Dict[str, Any]) -> List[str]:
        """Extract sensitive data patterns from finding."""
        patterns = []
        
        # Check finding description and metadata
        description = finding.get("description", "").lower()
        metadata = finding.get("metadata", {})
        
        sensitive_keywords = [
            "payment", "stripe", "paypal", "billing", "transaction",
            "password", "credential", "secret", "token",
            "ssn", "social_security", "credit_card",
            "email", "phone", "personal", "pii"
        ]
        
        for keyword in sensitive_keywords:
            if keyword in description:
                patterns.append(keyword)
        
        # Check file path
        file_path = finding.get("file_path", "").lower()
        for keyword in sensitive_keywords:
            if keyword in file_path:
                patterns.append(keyword)
        
        return list(set(patterns))  # Remove duplicates
    
    async def evaluate_policy(self, policy: PolicyRule, context: Dict[str, Any]) -> PolicyEvaluation:
        """Evaluate a single policy against the context."""
        try:
            matched_conditions = []
            
            for condition in policy.if_conditions:
                if await self.evaluate_condition(condition, context):
                    matched_conditions.append(condition)
                else:
                    # If any condition fails, the policy doesn't match
                    break
            
            matched = len(matched_conditions) == len(policy.if_conditions)
            
            reasoning = ""
            if matched:
                reasoning = f"Policy '{policy.name}' matched: {policy.description}"
                for condition in matched_conditions:
                    reasoning += f" | {condition.field} {condition.operator} {condition.value}"
            else:
                reasoning = f"Policy '{policy.name}' did not match"
            
            return PolicyEvaluation(
                rule_name=policy.name,
                action=policy.then_action,
                matched=matched,
                reasoning=reasoning
            )
        
        except Exception as e:
            return PolicyEvaluation(
                rule_name=policy.name,
                action=policy.then_action,
                matched=False,
                reasoning=f"Error evaluating policy: {str(e)}"
            )
    
    async def evaluate_condition(self, condition: PolicyCondition, context: Dict[str, Any]) -> bool:
        """Evaluate a single policy condition."""
        try:
            # Get the actual value from context
            actual_value = self.get_nested_value(context, condition.field)
            
            # Apply operator
            if condition.operator == "==":
                return actual_value == condition.value
            elif condition.operator == "!=":
                return actual_value != condition.value
            elif condition.operator == ">":
                return float(actual_value) > float(condition.value)
            elif condition.operator == "<":
                return float(actual_value) < float(condition.value)
            elif condition.operator == ">=":
                return float(actual_value) >= float(condition.value)
            elif condition.operator == "<=":
                return float(actual_value) <= float(condition.value)
            elif condition.operator == "in":
                return actual_value in condition.value
            elif condition.operator == "contains":
                if isinstance(condition.value, list):
                    return any(val in str(actual_value) for val in condition.value)
                else:
                    return str(condition.value) in str(actual_value)
            elif condition.operator == "startswith":
                return str(actual_value).startswith(str(condition.value))
            elif condition.operator == "endswith":
                return str(actual_value).endswith(str(condition.value))
            else:
                print(f"Unknown operator: {condition.operator}")
                return False
        
        except Exception as e:
            print(f"Error evaluating condition {condition.field}: {e}")
            return False
    
    def get_nested_value(self, obj: Dict[str, Any], path: str) -> Any:
        """Get nested value from dictionary using dot notation."""
        keys = path.split(".")
        current = obj
        
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return None
        
        return current
    
    def generate_reasoning(self, applied_rules: List[PolicyEvaluation], final_action: PolicyAction, context: Dict[str, Any]) -> str:
        """Generate human-readable reasoning for the policy decision."""
        matched_rules = [r for r in applied_rules if r.matched]
        
        if not matched_rules:
            return f"No policies matched. Default action: {final_action.value}"
        
        # Get the highest priority matched rule
        matched_rules.sort(key=lambda r: r.priority if hasattr(r, 'priority') else 100)
        primary_rule = matched_rules[0]
        
        reasoning = f"Primary rule: {primary_rule.rule_name} - {primary_rule.reasoning}"
        
        if len(matched_rules) > 1:
            reasoning += f" | {len(matched_rules) - 1} additional rules matched"
        
        reasoning += f" | Final action: {final_action.value}"
        
        return reasoning

# Initialize policy engine
policy_engine = PolicyEngine()

@app.post("/evaluate", response_model=PolicyResponse)
async def evaluate_policies_endpoint(request: PolicyRequest):
    """Evaluate a finding against security policies."""
    return await policy_engine.evaluate_policies(request)

@app.get("/policies", response_model=List[PolicyRule])
async def get_default_policies():
    """Get all default security policies."""
    return policy_engine.default_policies

@app.post("/policies/validate")
async def validate_custom_policy(policy_config: str):
    """Validate a custom policy configuration."""
    try:
        policies = policy_engine.parse_custom_policies(policy_config)
        return {
            "valid": True,
            "policy_count": len(policies),
            "policies": [
                {
                    "name": p.name,
                    "description": p.description,
                    "action": p.then_action.value,
                    "priority": p.priority,
                    "conditions_count": len(p.if_conditions)
                }
                for p in policies
            ]
        }
    except Exception as e:
        return {
            "valid": False,
            "error": str(e)
        }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "policy-engine",
        "default_policies": len(policy_engine.default_policies)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8008)
