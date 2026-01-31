#!/usr/bin/env python3
"""
GitHub Integration Service - Webhook handler for PR analysis.
Provides real-time security feedback on pull requests.
"""

import os
import json
import hmac
import hashlib
from typing import Dict, List, Any, Optional
from datetime import datetime

import httpx
from fastapi import FastAPI, Request, HTTPException, Header
from pydantic import BaseModel

app = FastAPI(title="GitHub Integration Service", version="1.0.0")

# GitHub configuration
GITHUB_WEBHOOK_SECRET = os.getenv("GITHUB_WEBHOOK_SECRET")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
HYBRID_SERVICE = os.getenv("HYBRID_SERVICE", "http://localhost:8004")

class PRAnalysisRequest(BaseModel):
    repository: str
    pr_number: int
    base_sha: str
    head_sha: str
    changed_files: List[str]

class PRComment(BaseModel):
    body: str
    commit_id: Optional[str] = None
    path: Optional[str] = None
    line: Optional[int] = None

class CheckRun(BaseModel):
    name: str
    head_sha: str
    status: str  # "queued", "in_progress", "completed"
    conclusion: Optional[str] = None  # "success", "failure", "neutral", "cancelled", "timed_out", "action_required"
    output: Optional[Dict[str, Any]] = None

class GitHubService:
    def __init__(self, token: str):
        self.token = token
        self.client = httpx.Client(
            headers={"Authorization": f"token {token}"},
            timeout=30.0
        )
    
    def verify_webhook_signature(self, payload: bytes, signature: str) -> bool:
        """Verify GitHub webhook signature."""
        if not GITHUB_WEBHOOK_SECRET:
            return True  # Skip verification if no secret configured
        
        expected_signature = hmac.new(
            GITHUB_WEBHOOK_SECRET.encode(),
            payload,
            hashlib.sha256
        ).hexdigest()
        
        return hmac.compare_digest(f"sha256={expected_signature}", signature)
    
    async def get_pr_diff(self, owner: str, repo: str, pr_number: int) -> Dict[str, Any]:
        """Get PR details and changed files."""
        try:
            # Get PR details
            pr_response = self.client.get(
                f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}"
            )
            pr_response.raise_for_status()
            pr_data = pr_response.json()
            
            # Get changed files
            files_response = self.client.get(
                f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/files"
            )
            files_response.raise_for_status()
            files_data = files_response.json()
            
            return {
                "pr": pr_data,
                "files": files_data
            }
        except Exception as e:
            print(f"Error getting PR diff: {e}")
            return {}
    
    async def create_check_run(self, owner: str, repo: str, check: CheckRun) -> Dict[str, Any]:
        """Create a GitHub check run."""
        try:
            payload = {
                "name": check.name,
                "head_sha": check.head_sha,
                "status": check.status
            }
            
            if check.conclusion:
                payload["conclusion"] = check.conclusion
            
            if check.output:
                payload["output"] = check.output
            
            response = self.client.post(
                f"https://api.github.com/repos/{owner}/{repo}/check-runs",
                json=payload
            )
            response.raise_for_status()
            return response.json()
        
        except Exception as e:
            print(f"Error creating check run: {e}")
            return {}
    
    async def create_pr_comment(self, owner: str, repo: str, pr_number: int, comment: PRComment) -> Dict[str, Any]:
        """Create a PR comment."""
        try:
            payload = {"body": comment.body}
            
            response = self.client.post(
                f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments",
                json=payload
            )
            response.raise_for_status()
            return response.json()
        
        except Exception as e:
            print(f"Error creating PR comment: {e}")
            return {}
    
    async def create_inline_comment(self, owner: str, repo: str, pr_number: int, comment: PRComment) -> Dict[str, Any]:
        """Create an inline PR comment on a specific line."""
        try:
            # First get the PR diff to find the correct position
            pr_diff = await self.get_pr_diff(owner, repo, pr_number)
            
            # Find the position in the diff for this file/line
            position = self.find_position_in_diff(pr_diff["files"], comment.path, comment.line)
            
            payload = {
                "body": comment.body,
                "commit_id": comment.commit_id,
                "path": comment.path,
                "position": position
            }
            
            response = self.client.post(
                f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/comments",
                json=payload
            )
            response.raise_for_status()
            return response.json()
        
        except Exception as e:
            print(f"Error creating inline comment: {e}")
            return {}
    
    def find_position_in_diff(self, files: List[Dict], path: str, line: int) -> int:
        """Find the position in the diff for a given file/line."""
        for file in files:
            if file["filename"] == path:
                # This is simplified - in reality, you'd need to parse the diff
                # to find the correct position for the line
                return line
        return 1
    
    async def create_suggested_change(self, owner: str, repo: str, pr_number: int, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Create a suggested change for a security finding."""
        try:
            # Create a formatted suggestion
            suggestion = f"""## 🔒 Security Fix Suggestion

**Issue:** {finding.get('title', 'Security Issue')}
**Severity:** {finding.get('severity', 'Unknown')}
**File:** `{finding.get('file_path', '')}:{finding.get('line', '')}`

### Description
{finding.get('description', '')}

### Recommended Fix
```python
{finding.get('recommendation', '# Add security check here')}
```

### Why This Matters
This change prevents potential security vulnerabilities by ensuring proper authorization and validation.

---
*Generated by AISec - AI Security Platform*
"""
            
            comment = PRComment(body=suggestion)
            return await self.create_pr_comment(owner, repo, pr_number, comment)
        
        except Exception as e:
            print(f"Error creating suggested change: {e}")
            return {}

# Initialize GitHub service
github_service = GitHubService(GITHUB_TOKEN) if GITHUB_TOKEN else None

@app.post("/webhook")
async def handle_webhook(request: Request, x_hub_signature: str = Header(None)):
    """Handle GitHub webhook events."""
    if not github_service:
        raise HTTPException(status_code=500, detail="GitHub service not configured")
    
    # Get the raw payload
    body = await request.body()
    
    # Verify signature
    if not github_service.verify_webhook_signature(body, x_hub_signature or ""):
        raise HTTPException(status_code=403, detail="Invalid signature")
    
    # Parse the webhook payload
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    
    event_type = request.headers.get("X-GitHub-Event")
    
    if event_type == "pull_request":
        return await handle_pull_request(payload)
    elif event_type == "push":
        return await handle_push(payload)
    else:
        return {"status": "ignored", "event": event_type}

async def handle_pull_request(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Handle pull request events."""
    try:
        action = payload.get("action")
        pr_data = payload.get("pull_request", {})
        
        if action in ["opened", "synchronize", "reopened"]:
            repo_full_name = payload.get("repository", {}).get("full_name", "")
            owner, repo = repo_full_name.split("/", 1)
            pr_number = pr_data.get("number")
            head_sha = pr_data.get("head", {}).get("sha")
            
            # Start analysis
            await start_pr_analysis(owner, repo, pr_number, head_sha)
            
            return {"status": "analysis_started", "pr": pr_number}
    
    except Exception as e:
        print(f"Error handling PR webhook: {e}")
        return {"status": "error", "error": str(e)}
    
    return {"status": "ignored", "action": payload.get("action")}

async def handle_push(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Handle push events."""
    # For now, we focus on PR events
    return {"status": "ignored", "event": "push"}

async def start_pr_analysis(owner: str, repo: str, pr_number: int, head_sha: str):
    """Start security analysis for a PR."""
    try:
        # Create initial check run
        check = CheckRun(
            name="AISec Security Analysis",
            head_sha=head_sha,
            status="in_progress"
        )
        
        await github_service.create_check_run(owner, repo, check)
        
        # Get PR details and changed files
        pr_diff = await github_service.get_pr_diff(owner, repo, pr_number)
        
        if not pr_diff:
            return
        
        # Extract file paths
        changed_files = [file["filename"] for file in pr_diff["files"]]
        
        # Run hybrid analysis
        async with httpx.AsyncClient() as client:
            analysis_response = await client.post(
                f"{HYBRID_SERVICE}/analyze",
                json={
                    "file_paths": changed_files,
                    "diff_content": json.dumps(pr_diff),
                    "languages": ["python", "typescript"],
                    "enable_llm": True,
                    "enable_reachability": True,
                    "confidence_threshold": 0.3
                },
                timeout=60.0
            )
        
        if analysis_response.status_code != 200:
            # Analysis failed
            failed_check = CheckRun(
                name="AISec Security Analysis",
                head_sha=head_sha,
                status="completed",
                conclusion="failure",
                output={
                    "title": "Security Analysis Failed",
                    "summary": "Unable to complete security analysis",
                    "text": analysis_response.text
                }
            )
            await github_service.create_check_run(owner, repo, failed_check)
            return
        
        analysis_data = analysis_response.json()
        findings = analysis_data.get("findings", [])
        
        # Create final check run
        if findings:
            # Security issues found
            critical_count = sum(1 for f in findings if f.get("severity") == "critical")
            high_count = sum(1 for f in findings if f.get("severity") == "high")
            
            summary = f"🚨 Found {len(findings)} security issues"
            if critical_count > 0:
                summary += f" ({critical_count} critical, {high_count} high)"
            
            check = CheckRun(
                name="AISec Security Analysis",
                head_sha=head_sha,
                status="completed",
                conclusion="failure",
                output={
                    "title": "Security Issues Detected",
                    "summary": summary,
                    "text": format_findings_for_github(findings)
                }
            )
        else:
            # No security issues
            check = CheckRun(
                name="AISec Security Analysis",
                head_sha=head_sha,
                status="completed",
                conclusion="success",
                output={
                    "title": "No Security Issues Found",
                    "summary": "✅ No security vulnerabilities detected in this PR",
                    "text": "The code passed all security checks."
                }
            )
        
        await github_service.create_check_run(owner, repo, check)
        
        # Create PR comments for critical findings
        for finding in findings:
            if finding.get("severity") in ["critical", "high"]:
                await github_service.create_suggested_change(owner, repo, pr_number, finding)
        
        # Create summary comment
        if findings:
            await create_summary_comment(owner, repo, pr_number, findings, analysis_data)
    
    except Exception as e:
        print(f"Error in PR analysis: {e}")
        
        # Create failed check run
        failed_check = CheckRun(
            name="AISec Security Analysis",
            head_sha=head_sha,
            status="completed",
            conclusion="failure",
            output={
                "title": "Analysis Error",
                "summary": "Security analysis encountered an error",
                "text": str(e)
            }
        )
        await github_service.create_check_run(owner, repo, failed_check)

def format_findings_for_github(findings: List[Dict[str, Any]]) -> str:
    """Format findings for GitHub check output."""
    if not findings:
        return "No security issues found."
    
    output = []
    for i, finding in enumerate(findings, 1):
        severity_emoji = {
            "critical": "🚨",
            "high": "⚠️",
            "medium": "⚡",
            "low": "ℹ️"
        }
        
        emoji = severity_emoji.get(finding.get("severity", "medium"), "ℹ️")
        
        output.append(f"{i}. {emoji} **{finding.get('title', 'Security Issue')}**")
        output.append(f"   📁 `{finding.get('file_path', '')}:{finding.get('line', '')}`")
        output.append(f"   💡 {finding.get('description', '')}")
        
        if finding.get("recommendation"):
            output.append(f"   🔧 {finding.get('recommendation', '')}")
        
        output.append("")
    
    return "\n".join(output)

async def create_summary_comment(owner: str, repo: str, pr_number: int, findings: List[Dict[str, Any]], analysis_data: Dict[str, Any]):
    """Create a summary comment on the PR."""
    try:
        critical_count = sum(1 for f in findings if f.get("severity") == "critical")
        high_count = sum(1 for f in findings if f.get("severity") == "high")
        medium_count = sum(1 for f in findings if f.get("severity") == "medium")
        low_count = sum(1 for f in findings if f.get("severity") == "low")
        
        summary = f"""## 🔒 AISec Security Analysis Report

**Analysis Time:** {analysis_data.get('analysis_time', 0):.2f}s
**Findings:** {len(findings)} total
- 🚨 Critical: {critical_count}
- ⚠️ High: {high_count}  
- ⚡ Medium: {medium_count}
- ℹ️ Low: {low_count}

### Sources
- 🔍 Semgrep: {analysis_data.get('semgrep_findings', 0)} findings
- 🤖 LLM Analysis: {analysis_data.get('llm_findings', 0)} findings
- 🔗 Reachability: {analysis_data.get('reachability_upgrades', 0)} upgrades
- 🔄 Deduplication: {analysis_data.get('deduplication_count', 0)} merged

### Recommendations
{"⚠️ **Action Required**" if critical_count > 0 or high_count > 0 else "✅ **Good to Merge**"}

Review the security findings above and apply the suggested fixes before merging.

---
*Analyzed by AISec - AI Security Platform*
"""
        
        comment = PRComment(body=summary)
        await github_service.create_pr_comment(owner, repo, pr_number, comment)
    
    except Exception as e:
        print(f"Error creating summary comment: {e}")

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "github-integration",
        "github_token": "configured" if GITHUB_TOKEN else "missing",
        "webhook_secret": "configured" if GITHUB_WEBHOOK_SECRET else "missing"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8006)
