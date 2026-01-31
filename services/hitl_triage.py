"""
Human-in-the-loop (HITL) Shadow Triage System
Implements 1% sampling of AI-generated fixes for human review to prevent model drift.
"""

import random
import json
import time
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from enum import Enum

class TriageStatus(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    NEEDS_REVIEW = "needs_review"

class ConfidenceLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

@dataclass
class ShadowTriageItem:
    """Represents an AI-generated fix selected for human review"""
    id: str
    timestamp: datetime
    original_vulnerability: Dict[str, Any]
    ai_generated_fix: Dict[str, Any]
    confidence_score: float
    risk_level: str
    file_path: str
    repository: str
    author: str
    pr_url: Optional[str] = None
    triage_status: TriageStatus = TriageStatus.PENDING
    reviewer: Optional[str] = None
    review_notes: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage"""
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        if self.reviewed_at:
            data['reviewed_at'] = self.reviewed_at.isoformat()
        return data
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ShadowTriageItem':
        """Create from dictionary"""
        data['timestamp'] = datetime.fromisoformat(data['timestamp'])
        if data.get('reviewed_at'):
            data['reviewed_at'] = datetime.fromisoformat(data['reviewed_at'])
        data['triage_status'] = TriageStatus(data['triage_status'])
        return cls(**data)

class ShadowTriageManager:
    """Manages the shadow triage process for AI-generated fixes"""
    
    def __init__(self, sampling_rate: float = 0.01, storage_path: str = "/tmp/aisec_triage"):
        self.sampling_rate = sampling_rate
        self.storage_path = storage_path
        self.logger = logging.getLogger(__name__)
        
        # Ensure storage directory exists
        import os
        os.makedirs(storage_path, exist_ok=True)
        
        # Initialize triage queue
        self.pending_items: List[ShadowTriageItem] = []
        self.reviewed_items: List[ShadowTriageItem] = []
        
        # Load existing data
        self._load_triage_data()
        
    def should_sample(self, fix_data: Dict[str, Any]) -> bool:
        """Determine if a fix should be sampled for shadow triage"""
        # Always sample high-risk or low-confidence fixes
        risk_level = fix_data.get('risk_level', '').lower()
        confidence = fix_data.get('confidence', 1.0)
        
        if risk_level in ['critical', 'high'] and confidence < 0.8:
            return True
        
        # Sample based on configured rate
        return random.random() < self.sampling_rate
    
    def add_to_triage(self, fix_data: Dict[str, Any]) -> Optional[str]:
        """Add a fix to the shadow triage queue"""
        if not self.should_sample(fix_data):
            return None
        
        # Create triage item
        item = ShadowTriageItem(
            id=f"triage_{int(time.time())}_{random.randint(1000, 9999)}",
            timestamp=datetime.now(),
            original_vulnerability=fix_data.get('vulnerability', {}),
            ai_generated_fix=fix_data.get('fix', {}),
            confidence_score=fix_data.get('confidence', 0.0),
            risk_level=fix_data.get('risk_level', 'unknown'),
            file_path=fix_data.get('file_path', ''),
            repository=fix_data.get('repository', ''),
            author=fix_data.get('author', 'ai-system'),
            pr_url=fix_data.get('pr_url')
        )
        
        self.pending_items.append(item)
        self._save_triage_data()
        
        # Send notification to security team
        self._send_triage_notification(item)
        
        self.logger.info(f"Added fix to shadow triage: {item.id}")
        return item.id
    
    def get_pending_items(self, reviewer: Optional[str] = None) -> List[ShadowTriageItem]:
        """Get pending triage items, optionally filtered by reviewer"""
        items = self.pending_items.copy()
        if reviewer:
            # Filter items assigned to this reviewer
            items = [item for item in items if item.reviewer == reviewer]
        return items
    
    def review_item(self, item_id: str, status: TriageStatus, 
                   reviewer: str, notes: Optional[str] = None) -> bool:
        """Review a triage item"""
        # Find the item
        item = None
        for i, pending_item in enumerate(self.pending_items):
            if pending_item.id == item_id:
                item = self.pending_items.pop(i)
                break
        
        if not item:
            return False
        
        # Update item
        item.triage_status = status
        item.reviewer = reviewer
        item.review_notes = notes
        item.reviewed_at = datetime.now()
        
        # Move to reviewed items
        self.reviewed_items.append(item)
        self._save_triage_data()
        
        # Update model metrics based on review
        self._update_model_metrics(item)
        
        self.logger.info(f"Reviewed triage item {item_id}: {status.value} by {reviewer}")
        return True
    
    def get_triage_statistics(self, days: int = 30) -> Dict[str, Any]:
        """Get triage statistics for the last N days"""
        cutoff_date = datetime.now() - timedelta(days=days)
        
        recent_items = [
            item for item in self.reviewed_items 
            if item.reviewed_at and item.reviewed_at > cutoff_date
        ]
        
        total_reviews = len(recent_items)
        if total_reviews == 0:
            return {
                'total_reviews': 0,
                'approval_rate': 0.0,
                'rejection_rate': 0.0,
                'avg_confidence': 0.0,
                'high_risk_reviews': 0
            }
        
        approved = sum(1 for item in recent_items if item.triage_status == TriageStatus.APPROVED)
        rejected = sum(1 for item in recent_items if item.triage_status == TriageStatus.REJECTED)
        high_risk = sum(1 for item in recent_items if item.risk_level.lower() in ['critical', 'high'])
        avg_confidence = sum(item.confidence_score for item in recent_items) / total_reviews
        
        return {
            'total_reviews': total_reviews,
            'approval_rate': approved / total_reviews,
            'rejection_rate': rejected / total_reviews,
            'avg_confidence': avg_confidence,
            'high_risk_reviews': high_risk,
            'pending_items': len(self.pending_items)
        }
    
    def detect_model_drift(self, days: int = 7) -> Dict[str, Any]:
        """Detect potential model drift based on recent reviews"""
        stats = self.get_triage_statistics(days)
        
        drift_indicators = {
            'drift_detected': False,
            'indicators': [],
            'severity': 'low'
        }
        
        # Check for high rejection rate
        if stats['rejection_rate'] > 0.3:  # 30% rejection rate
            drift_indicators['drift_detected'] = True
            drift_indicators['indicators'].append(
                f"High rejection rate: {stats['rejection_rate']:.1%}"
            )
            drift_indicators['severity'] = 'high'
        
        # Check for low confidence
        if stats['avg_confidence'] < 0.6:
            drift_indicators['drift_detected'] = True
            drift_indicators['indicators'].append(
                f"Low average confidence: {stats['avg_confidence']:.2f}"
            )
            if drift_indicators['severity'] != 'high':
                drift_indicators['severity'] = 'medium'
        
        # Check for high-risk items
        if stats['high_risk_reviews'] > stats['total_reviews'] * 0.5:
            drift_indicators['drift_detected'] = True
            drift_indicators['indicators'].append(
                f"High proportion of high-risk reviews: {stats['high_risk_reviews']}/{stats['total_reviews']}"
            )
        
        return drift_indicators
    
    def _send_triage_notification(self, item: ShadowTriageItem):
        """Send notification to security team about new triage item"""
        try:
            # This would integrate with Slack/Teams
            notification = {
                'type': 'shadow_triage',
                'item_id': item.id,
                'risk_level': item.risk_level,
                'confidence': item.confidence_score,
                'file_path': item.file_path,
                'repository': item.repository,
                'timestamp': item.timestamp.isoformat(),
                'action_url': f"https://aisec.dev/triage/{item.id}"
            }
            
            # Log notification (in production, this would send to Slack/Teams)
            self.logger.info(f"Shadow triage notification: {json.dumps(notification)}")
            
        except Exception as e:
            self.logger.error(f"Failed to send triage notification: {e}")
    
    def _update_model_metrics(self, item: ShadowTriageItem):
        """Update model performance metrics based on human review"""
        try:
            # This would update the model's performance metrics
            # In production, this would feed into a monitoring system
            metrics = {
                'item_id': item.id,
                'review_outcome': item.triage_status.value,
                'confidence_score': item.confidence_score,
                'risk_level': item.risk_level,
                'review_timestamp': item.reviewed_at.isoformat()
            }
            
            self.logger.info(f"Model metrics update: {json.dumps(metrics)}")
            
        except Exception as e:
            self.logger.error(f"Failed to update model metrics: {e}")
    
    def _save_triage_data(self):
        """Save triage data to storage"""
        try:
            import os
            data_file = os.path.join(self.storage_path, 'triage_data.json')
            
            data = {
                'pending_items': [item.to_dict() for item in self.pending_items],
                'reviewed_items': [item.to_dict() for item in self.reviewed_items],
                'last_updated': datetime.now().isoformat()
            }
            
            with open(data_file, 'w') as f:
                json.dump(data, f, indent=2)
                
        except Exception as e:
            self.logger.error(f"Failed to save triage data: {e}")
    
    def _load_triage_data(self):
        """Load triage data from storage"""
        try:
            import os
            data_file = os.path.join(self.storage_path, 'triage_data.json')
            
            if not os.path.exists(data_file):
                return
            
            with open(data_file, 'r') as f:
                data = json.load(f)
            
            # Load pending items
            self.pending_items = [
                ShadowTriageItem.from_dict(item_data) 
                for item_data in data.get('pending_items', [])
            ]
            
            # Load reviewed items
            self.reviewed_items = [
                ShadowTriageItem.from_dict(item_data) 
                for item_data in data.get('reviewed_items', [])
            ]
            
            self.logger.info(f"Loaded {len(self.pending_items)} pending and {len(self.reviewed_items)} reviewed items")
            
        except Exception as e:
            self.logger.error(f"Failed to load triage data: {e}")

# Global instance
_triage_manager = None

def get_triage_manager() -> ShadowTriageManager:
    """Get the global triage manager instance"""
    global _triage_manager
    if _triage_manager is None:
        _triage_manager = ShadowTriageManager()
    return _triage_manager

def sample_for_triage(fix_data: Dict[str, Any]) -> Optional[str]:
    """Convenience function to sample a fix for triage"""
    manager = get_triage_manager()
    return manager.add_to_triage(fix_data)
