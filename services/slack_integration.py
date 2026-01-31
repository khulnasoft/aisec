#!/usr/bin/env python3
"""
Slack/Teams Integration - Human-in-the-loop triage for uncertain findings.
Notifies security teams when AI needs human judgment on security decisions.
"""

import os
import json
import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta

import httpx
from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel

app = FastAPI(title="Slack Integration Service", version="3.0.0")

# Integration configuration
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL")
TEAMS_WEBHOOK_URL = os.getenv("TEAMS_WEBHOOK_URL")
SECURITY_CHANNEL = os.getenv("SECURITY_CHANNEL", "#security-alerts")

class TriageRequest(BaseModel):
    finding_id: str
    finding: Dict[str, Any]
    risk_score: Dict[str, Any]
    file_path: str
    pr_number: Optional[int] = None
    repository: str
    urgency: str  # "low", "medium", "high", "critical"

class TriageResponse(BaseModel):
    message_id: str
    expires_at: datetime
    response_url: str
    success: bool

class TriageAction(BaseModel):
    action: str  # "block", "allow", "more_info"
    user: str
    timestamp: datetime
    reasoning: Optional[str] = None

class TriageDecision(BaseModel):
    finding_id: str
    action: str
    user: str
    reasoning: str
    timestamp: datetime

# In-memory storage for triage decisions (would use Redis in production)
triage_decisions: Dict[str, TriageDecision] = {}
pending_triage: Dict[str, Dict[str, Any]] = {}

class SlackIntegration:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
    
    async def send_triage_request(self, request: TriageRequest) -> TriageResponse:
        """Send a triage request to Slack/Teams."""
        try:
            # Create interactive message
            message = self.create_triage_message(request)
            
            # Send to Slack
            if SLACK_WEBHOOK_URL:
                response = await self.client.post(
                    SLACK_WEBHOOK_URL,
                    json=message
                )
                response.raise_for_status()
                
                # Extract message ID from response (simplified)
                message_id = f"triage_{request.finding_id}_{datetime.now().timestamp()}"
                
                # Store pending triage
                pending_triage[message_id] = {
                    "finding_id": request.finding_id,
                    "request": request.dict(),
                    "created_at": datetime.now(),
                    "expires_at": datetime.now() + timedelta(hours=24)
                }
                
                return TriageResponse(
                    message_id=message_id,
                    expires_at=pending_triage[message_id]["expires_at"],
                    response_url="",  # Would be actual response URL from Slack
                    success=True
                )
            
            else:
                # Fallback: log to console
                print(f"TRIAGE REQUEST: {request.dict()}")
                return TriageResponse(
                    message_id=f"console_{request.finding_id}",
                    expires_at=datetime.now() + timedelta(hours=24),
                    response_url="",
                    success=True
                )
        
        except Exception as e:
            print(f"Error sending triage request: {e}")
            return TriageResponse(
                message_id="",
                expires_at=datetime.now(),
                response_url="",
                success=False
            )
    
    def create_triage_message(self, request: TriageRequest) -> Dict[str, Any]:
        """Create an interactive Slack message for triage."""
        risk_level = request.risk_score.get("risk_level", "unknown")
        confidence = request.risk_score.get("factors", {}).get("confidence", 0)
        overall_score = request.risk_score.get("overall_score", 0)
        
        # Create urgency emoji
        urgency_emoji = {
            "low": "ℹ️",
            "medium": "⚡",
            "high": "⚠️",
            "critical": "🚨"
        }.get(request.urgency, "❓")
        
        message = {
            "text": f"{urgency_emoji} Security Triage Required",
            "attachments": [
                {
                    "color": self.get_color_for_urgency(request.urgency),
                    "title": f"Security Finding Needs Review: {request.finding.get('title', 'Unknown Issue')}",
                    "title_link": f"https://github.com/{request.repository}/pull/{request.pr_number}" if request.pr_number else "",
                    "fields": [
                        {
                            "title": "Repository",
                            "value": request.repository,
                            "short": True
                        },
                        {
                            "title": "File",
                            "value": f"`{request.file_path}`",
                            "short": True
                        },
                        {
                            "title": "Risk Level",
                            "value": f"{risk_level.upper()} ({overall_score:.1f}/100)",
                            "short": True
                        },
                        {
                            "title": "AI Confidence",
                            "value": f"{confidence:.1%}",
                            "short": True
                        },
                        {
                            "title": "Description",
                            "value": request.finding.get('description', 'No description available'),
                            "short": False
                        }
                    ],
                    "actions": [
                        {
                            "name": "block",
                            "text": "🚫 Block PR",
                            "type": "button",
                            "value": json.dumps({
                                "finding_id": request.finding_id,
                                "action": "block",
                                "urgency": request.urgency
                            })
                        },
                        {
                            "name": "allow",
                            "text": "✅ Allow",
                            "type": "button",
                            "value": json.dumps({
                                "finding_id": request.finding_id,
                                "action": "allow",
                                "urgency": request.urgency
                            })
                        },
                        {
                            "name": "more_info",
                            "text": "🔍 More Info",
                            "type": "button",
                            "value": json.dumps({
                                "finding_id": request.finding_id,
                                "action": "more_info",
                                "urgency": request.urgency
                            })
                        }
                    ],
                    "footer": "AISec Security Platform",
                    "ts": datetime.now().timestamp()
                }
            ]
        }
        
        return message
    
    def get_color_for_urgency(self, urgency: str) -> str:
        """Get Slack color for urgency level."""
        colors = {
            "low": "good",      # green
            "medium": "warning", # yellow
            "high": "danger",   # red
            "critical": "#8B0000"  # dark red
        }
        return colors.get(urgency, "good")
    
    async def handle_triage_response(self, payload: Dict[str, Any]) -> bool:
        """Handle response from Slack/Teams triage."""
        try:
            # Parse the action payload
            action_value = json.loads(payload.get("actions", [{}])[0].get("value", "{}"))
            finding_id = action_value.get("finding_id")
            action = action_value.get("action")
            user = payload.get("user", {}).get("name", "unknown")
            
            # Store the decision
            decision = TriageDecision(
                finding_id=finding_id,
                action=action,
                user=user,
                reasoning=f"Manual triage via Slack: {action}",
                timestamp=datetime.now()
            )
            
            triage_decisions[finding_id] = decision
            
            # Send confirmation message
            await self.send_confirmation_message(finding_id, action, user)
            
            return True
        
        except Exception as e:
            print(f"Error handling triage response: {e}")
            return False
    
    async def send_confirmation_message(self, finding_id: str, action: str, user: str):
        """Send confirmation message to Slack."""
        try:
            action_emoji = {
                "block": "🚫",
                "allow": "✅",
                "more_info": "🔍"
            }.get(action, "❓")
            
            message = {
                "text": f"{action_emoji} Triage Decision Recorded",
                "attachments": [
                    {
                        "color": "good",
                        "fields": [
                            {
                                "title": "Finding ID",
                                "value": finding_id,
                                "short": True
                            },
                            {
                                "title": "Decision",
                                "value": action.upper(),
                                "short": True
                            },
                            {
                                "title": "Reviewed By",
                                "value": user,
                                "short": True
                            },
                            {
                                "title": "Time",
                                "value": datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
                                "short": True
                            }
                        ]
                    }
                ]
            }
            
            if SLACK_WEBHOOK_URL:
                async with httpx.AsyncClient() as client:
                    await client.post(SLACK_WEBHOOK_URL, json=message)
        
        except Exception as e:
            print(f"Error sending confirmation: {e}")

# Initialize integration
slack_integration = SlackIntegration()

@app.post("/triage", response_model=TriageResponse)
async def request_triage(request: TriageRequest):
    """Request human triage for a security finding."""
    return await slack_integration.send_triage_request(request)

@app.post("/webhook")
async def handle_slack_webhook(payload: Dict[str, Any]):
    """Handle interactive webhook responses from Slack."""
    success = await slack_integration.handle_triage_response(payload)
    return {"status": "success" if success else "error"}

@app.get("/decisions/{finding_id}")
async def get_triage_decision(finding_id: str):
    """Get triage decision for a finding."""
    decision = triage_decisions.get(finding_id)
    if decision:
        return decision.dict()
    else:
        return {"found": False, "message": "No triage decision found"}

@app.get("/decisions")
async def list_triage_decisions():
    """List all triage decisions."""
    return {
        "total_decisions": len(triage_decisions),
        "decisions": [decision.dict() for decision in triage_decisions.values()]
    }

@app.delete("/decisions/{finding_id}")
async def clear_triage_decision(finding_id: str):
    """Clear a triage decision."""
    if finding_id in triage_decisions:
        del triage_decisions[finding_id]
        return {"success": True, "message": "Decision cleared"}
    else:
        return {"success": False, "message": "Decision not found"}

@app.post("/simulate-triage")
async def simulate_triage_request():
    """Simulate a triage request for testing."""
    sample_request = TriageRequest(
        finding_id="test-001",
        finding={
            "title": "Potential SQL Injection",
            "description": "User input directly concatenated into SQL query",
            "severity": "high",
            "sources": ["llm"]
        },
        risk_score={
            "risk_level": "high",
            "overall_score": 75.5,
            "factors": {
                "confidence": 0.6,
                "reachability": 0.8,
                "sensitivity": 0.7
            }
        },
        file_path="examples/vulnerable_code.py",
        pr_number=42,
        repository="aisec/test-repo",
        urgency="high"
    )
    
    return await slack_integration.send_triage_request(sample_request)

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "slack-integration",
        "slack_configured": bool(SLACK_WEBHOOK_URL),
        "teams_configured": bool(TEAMS_WEBHOOK_URL),
        "pending_triage": len(pending_triage),
        "decisions_made": len(triage_decisions)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8010)
