#!/usr/bin/env python3
"""
Feedback Service - Learning from developer fix acceptance/rejection.
Implements RLHF pipeline and developer security scorecard.
"""

import os
import json
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from collections import defaultdict, Counter

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Feedback Service", version="4.0.0")

class FixFeedback(BaseModel):
    fix_id: str
    action: str  # "applied", "modified", "rejected"
    reason: Optional[str] = None
    developer_id: str
    file_path: str
    timestamp: datetime
    finding_id: Optional[str] = None
    strategy_used: Optional[str] = None
    confidence_before: Optional[float] = None
    confidence_after: Optional[float] = None

class DeveloperStats(BaseModel):
    developer_id: str
    total_fixes: int
    applied_fixes: int
    rejected_fixes: int
    modified_fixes: int
    acceptance_rate: float
    security_score: float
    streak_days: int
    last_active: datetime
    skills_breakdown: Dict[str, int]  # skill -> count
    monthly_stats: Dict[str, int]    # month -> fixes

class SecurityScorecard(BaseModel):
    developer_id: str
    current_score: int
    rank: str
    total_fixed: int
    skill_badges: List[str]
    achievements: List[Dict[str, Any]]
    streak_info: Dict[str, Any]
    monthly_progress: List[Dict[str, Any]]

class RLHFUpdate(BaseModel):
    vulnerability_type: str
    rejected_patterns: List[str]
    preferred_strategies: List[str]
    code_style_preferences: Dict[str, Any]
    confidence_adjustments: Dict[str, float]

# In-memory storage (would use database in production)
feedback_data: List[FixFeedback] = []
developer_stats: Dict[str, DeveloperStats] = {}
rlhf_insights: Dict[str, RLHFUpdate] = {}

class FeedbackService:
    def __init__(self):
        self.initialize_default_stats()
    
    def initialize_default_stats(self):
        """Initialize default developer statistics."""
        # This would load from database in production
        pass
    
    async def record_feedback(self, feedback: FixFeedback) -> bool:
        """Record developer feedback on a fix."""
        try:
            # Store the feedback
            feedback_data.append(feedback)
            
            # Update developer statistics
            await self.update_developer_stats(feedback)
            
            # Update RLHF insights
            await self.update_rlhf_insights(feedback)
            
            # Update scorecard
            await self.update_scorecard(feedback.developer_id)
            
            return True
        
        except Exception as e:
            print(f"Error recording feedback: {e}")
            return False
    
    async def update_developer_stats(self, feedback: FixFeedback):
        """Update developer statistics based on feedback."""
        dev_id = feedback.developer_id
        
        if dev_id not in developer_stats:
            developer_stats[dev_id] = DeveloperStats(
                developer_id=dev_id,
                total_fixes=0,
                applied_fixes=0,
                rejected_fixes=0,
                modified_fixes=0,
                acceptance_rate=0.0,
                security_score=0.0,
                streak_days=0,
                last_active=feedback.timestamp,
                skills_breakdown=defaultdict(int),
                monthly_stats=defaultdict(int)
            )
        
        stats = developer_stats[dev_id]
        stats.total_fixes += 1
        stats.last_active = feedback.timestamp
        
        # Update action counts
        if feedback.action == "applied":
            stats.applied_fixes += 1
        elif feedback.action == "rejected":
            stats.rejected_fixes += 1
        elif feedback.action == "modified":
            stats.modified_fixes += 1
        
        # Calculate acceptance rate
        stats.acceptance_rate = (stats.applied_fixes + stats.modified_fixes) / stats.total_fixes
        
        # Update security score
        stats.security_score = self.calculate_security_score(stats)
        
        # Update streak
        stats.streak_days = self.calculate_streak(dev_id)
        
        # Update skills breakdown
        if feedback.finding_id:
            skill = self.extract_skill_from_finding(feedback.finding_id)
            stats.skills_breakdown[skill] += 1
        
        # Update monthly stats
        month_key = feedback.timestamp.strftime("%Y-%m")
        stats.monthly_stats[month_key] += 1
    
    def calculate_security_score(self, stats: DeveloperStats) -> float:
        """Calculate security score based on various factors."""
        base_score = 0.0
        
        # Base score from total fixes
        base_score += min(stats.total_fixes * 2, 40)  # Max 40 points
        
        # Acceptance rate bonus
        base_score += stats.acceptance_rate * 30  # Max 30 points
        
        # Streak bonus
        base_score += min(stats.streak_days * 0.5, 15)  # Max 15 points
        
        # Skill diversity bonus
        skill_diversity = len(stats.skills_breakdown)
        base_score += min(skill_diversity * 3, 15)  # Max 15 points
        
        return min(base_score, 100.0)
    
    def calculate_streak(self, developer_id: str) -> int:
        """Calculate consecutive days with security activity."""
        dev_feedback = [f for f in feedback_data if f.developer_id == developer_id]
        
        if not dev_feedback:
            return 0
        
        # Sort by timestamp
        dev_feedback.sort(key=lambda x: x.timestamp, reverse=True)
        
        streak = 0
        current_date = datetime.now().date()
        
        for feedback in dev_feedback:
            if feedback.timestamp.date() == current_date:
                streak += 1
                current_date -= timedelta(days=1)
            elif feedback.timestamp.date() < current_date:
                break
        
        return streak
    
    def extract_skill_from_finding(self, finding_id: str) -> str:
        """Extract security skill from finding ID."""
        if "sql" in finding_id.lower():
            return "sql_injection"
        elif "idor" in finding_id.lower():
            return "access_control"
        elif "xss" in finding_id.lower():
            return "xss_prevention"
        elif "command" in finding_id.lower():
            return "command_injection"
        elif "auth" in finding_id.lower():
            return "authentication"
        else:
            return "general_security"
    
    async def update_rlhf_insights(self, feedback: FixFeedback):
        """Update RLHF insights based on feedback."""
        if feedback.action != "rejected":
            return
        
        # Extract vulnerability type
        vuln_type = self.extract_vulnerability_type(feedback)
        
        if vuln_type not in rlhf_insights:
            rlhf_insights[vuln_type] = RLHFUpdate(
                vulnerability_type=vuln_type,
                rejected_patterns=[],
                preferred_strategies=[],
                code_style_preferences={},
                confidence_adjustments={}
            )
        
        insight = rlhf_insights[vuln_type]
        
        # Add rejection reason
        if feedback.reason:
            insight.rejected_patterns.append(feedback.reason)
        
        # Track preferred strategies
        if feedback.strategy_used and feedback.action == "applied":
            if feedback.strategy_used not in insight.preferred_strategies:
                insight.preferred_strategies.append(feedback.strategy_used)
        
        # Adjust confidence based on feedback
        if feedback.confidence_before and feedback.confidence_after:
            confidence_change = feedback.confidence_after - feedback.confidence_before
            insight.confidence_adjustments[feedback.strategy_used] = confidence_change
    
    def extract_vulnerability_type(self, feedback: FixFeedback) -> str:
        """Extract vulnerability type from feedback."""
        if feedback.finding_id:
            return self.extract_skill_from_finding(feedback.finding_id)
        return "general"
    
    async def update_scorecard(self, developer_id: str):
        """Update developer security scorecard."""
        if developer_id not in developer_stats:
            return
        
        stats = developer_stats[developer_id]
        
        # Calculate rank
        rank = self.calculate_rank(stats.security_score)
        
        # Get skill badges
        badges = self.calculate_skill_badges(stats.skills_breakdown)
        
        # Get achievements
        achievements = self.calculate_achievements(stats)
        
        # Get streak info
        streak_info = self.get_streak_info(stats.streak_days)
        
        # Get monthly progress
        monthly_progress = self.get_monthly_progress(stats.monthly_stats)
        
        # Store scorecard (would be in database)
        scorecard = SecurityScorecard(
            developer_id=developer_id,
            current_score=int(stats.security_score),
            rank=rank,
            total_fixed=stats.applied_fixes + stats.modified_fixes,
            skill_badges=badges,
            achievements=achievements,
            streak_info=streak_info,
            monthly_progress=monthly_progress
        )
        
        # In production, this would be stored in database
        return scorecard
    
    def calculate_rank(self, score: float) -> str:
        """Calculate developer rank based on score."""
        if score >= 90:
            return "Security Expert"
        elif score >= 75:
            return "Security Guardian"
        elif score >= 60:
            return "Security Defender"
        elif score >= 40:
            return "Security Learner"
        else:
            return "Security Novice"
    
    def calculate_skill_badges(self, skills_breakdown: Dict[str, int]) -> List[str]:
        """Calculate skill badges based on expertise areas."""
        badges = []
        
        for skill, count in skills_breakdown.items():
            if count >= 10:
                badges.append(f"🏆 {skill.replace('_', ' ').title()} Master")
            elif count >= 5:
                badges.append(f"🥈 {skill.replace('_', ' ').title()} Expert")
            elif count >= 3:
                badges.append(f"🥉 {skill.replace('_', ' ').title()} Skilled")
        
        return badges
    
    def calculate_achievements(self, stats: DeveloperStats) -> List[Dict[str, Any]]:
        """Calculate developer achievements."""
        achievements = []
        
        if stats.total_fixes >= 50:
            achievements.append({
                "name": "Security Champion",
                "description": "Fixed 50+ security issues",
                "icon": "🏆",
                "earned_at": datetime.now().isoformat()
            })
        
        if stats.streak_days >= 30:
            achievements.append({
                "name": "Consistency King",
                "description": "30-day security streak",
                "icon": "🔥",
                "earned_at": datetime.now().isoformat()
            })
        
        if stats.acceptance_rate >= 0.9:
            achievements.append({
                "name": "Quality Fixer",
                "description": "90%+ fix acceptance rate",
                "icon": "✨",
                "earned_at": datetime.now().isoformat()
            })
        
        if len(stats.skills_breakdown) >= 5:
            achievements.append({
                "name": "Versatile Defender",
                "description": "Skilled in 5+ security areas",
                "icon": "🛡️",
                "earned_at": datetime.now().isoformat()
            })
        
        return achievements
    
    def get_streak_info(self, streak_days: int) -> Dict[str, Any]:
        """Get streak information."""
        return {
            "current_streak": streak_days,
            "best_streak": streak_days,  # Would calculate from history
            "streak_milestones": [
                {"days": 7, "name": "Week Warrior", "achieved": streak_days >= 7},
                {"days": 30, "name": "Monthly Master", "achieved": streak_days >= 30},
                {"days": 100, "name": "Century Club", "achieved": streak_days >= 100}
            ]
        }
    
    def get_monthly_progress(self, monthly_stats: Dict[str, int]) -> List[Dict[str, Any]]:
        """Get monthly progress data."""
        progress = []
        
        # Get last 6 months
        current_month = datetime.now().strftime("%Y-%m")
        for i in range(6):
            month_key = (datetime.now().replace(day=1) - timedelta(days=30*i)).strftime("%Y-%m")
            count = monthly_stats.get(month_key, 0)
            
            progress.append({
                "month": month_key,
                "fixes_applied": count,
                "security_score": min(count * 5, 100)  # Simple scoring
            })
        
        return progress[::-1]  # Reverse to show chronological order
    
    async def get_rlhf_insights(self) -> Dict[str, RLHFUpdate]:
        """Get all RLHF insights for model improvement."""
        return rlhf_insights
    
    async def get_leaderboard(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get developer leaderboard."""
        leaderboard = []
        
        for dev_id, stats in developer_stats.items():
            leaderboard.append({
                "developer_id": dev_id,
                "security_score": stats.security_score,
                "total_fixes": stats.total_fixes,
                "acceptance_rate": stats.acceptance_rate,
                "streak_days": stats.streak_days,
                "rank": self.calculate_rank(stats.security_score)
            })
        
        # Sort by security score
        leaderboard.sort(key=lambda x: x["security_score"], reverse=True)
        
        return leaderboard[:limit]

# Initialize feedback service
feedback_service = FeedbackService()

@app.post("/feedback")
async def record_feedback(feedback: FixFeedback):
    """Record developer feedback on fixes."""
    success = await feedback_service.record_feedback(feedback)
    return {"success": success}

@app.get("/scorecard/{developer_id}", response_model=SecurityScorecard)
async def get_scorecard(developer_id: str):
    """Get developer security scorecard."""
    scorecard = await feedback_service.update_scorecard(developer_id)
    if not scorecard:
        raise HTTPException(status_code=404, detail="Developer not found")
    return scorecard

@app.get("/leaderboard")
async def get_leaderboard(limit: int = 10):
    """Get developer leaderboard."""
    return await feedback_service.get_leaderboard(limit)

@app.get("/rlhf-insights")
async def get_rlhf_insights():
    """Get RLHF insights for model improvement."""
    return await feedback_service.get_rlhf_insights()

@app.get("/stats/{developer_id}")
async def get_developer_stats(developer_id: str):
    """Get detailed developer statistics."""
    if developer_id not in developer_stats:
        raise HTTPException(status_code=404, detail="Developer not found")
    
    return developer_stats[developer_id].dict()

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "feedback-service",
        "total_feedback": len(feedback_data),
        "active_developers": len(developer_stats),
        "rlhf_insights": len(rlhf_insights)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8012)
