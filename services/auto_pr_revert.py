"""
Auto-PR One-Click Revert System
Provides instant rollback capability for AI-generated fixes with integrated ticketing.
"""

import json
import time
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from enum import Enum

class RevertStatus(Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"

class TicketPriority(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

@dataclass
class RevertRequest:
    id: str
    original_pr_id: str
    repository: str
    file_path: str
    commit_hash: str
    reason: str
    requester: str
    priority: TicketPriority
    timestamp: datetime
    status: RevertStatus = RevertStatus.PENDING
    ticket_id: Optional[str] = None
    revert_pr_id: Optional[str] = None
    error_message: Optional[str] = None
    completed_at: Optional[datetime] = None

class AutoPRRevertManager:
    """Manages one-click revert functionality for AI-generated fixes"""
    
    def __init__(self, storage_path: str = "/tmp/aisec_reverts"):
        self.storage_path = storage_path
        self.logger = logging.getLogger(__name__)
        
        import os
        os.makedirs(storage_path, exist_ok=True)
        
        self.pending_reverts: List[RevertRequest] = []
        self.completed_reverts: List[RevertRequest] = []
        self._load_revert_data()
    
    def create_revert_request(self, original_pr_data: Dict[str, Any], 
                            reason: str, requester: str,
                            priority: TicketPriority = TicketPriority.HIGH) -> str:
        """Create a revert request for an AI-generated fix"""
        
        revert_request = RevertRequest(
            id=f"revert_{int(time.time())}_{hash(original_pr_data['pr_url']) % 10000}",
            original_pr_id=original_pr_data['pr_id'],
            repository=original_pr_data['repository'],
            file_path=original_pr_data.get('file_path', ''),
            commit_hash=original_pr_data.get('commit_hash', ''),
            reason=reason,
            requester=requester,
            priority=priority,
            timestamp=datetime.now()
        )
        
        ticket_id = self._create_investigation_ticket(revert_request)
        revert_request.ticket_id = ticket_id
        
        self.pending_reverts.append(revert_request)
        self._save_revert_data()
        self._send_revert_notifications(revert_request)
        
        self.logger.info(f"Created revert request: {revert_request.id}")
        return revert_request.id
    
    def execute_revert(self, revert_id: str) -> bool:
        """Execute the revert process"""
        revert_request = None
        for i, pending in enumerate(self.pending_reverts):
            if pending.id == revert_id:
                revert_request = self.pending_reverts.pop(i)
                break
        
        if not revert_request:
            self.logger.error(f"Revert request not found: {revert_id}")
            return False
        
        revert_request.status = RevertStatus.IN_PROGRESS
        self._save_revert_data()
        
        try:
            revert_pr_id = self._execute_git_revert(revert_request)
            revert_request.revert_pr_id = revert_pr_id
            revert_request.status = RevertStatus.COMPLETED
            revert_request.completed_at = datetime.now()
            
            self._update_ticket(revert_request, "Revert completed successfully")
            self.completed_reverts.append(revert_request)
            self._save_revert_data()
            
            self.logger.info(f"Successfully executed revert: {revert_id}")
            return True
            
        except Exception as e:
            revert_request.status = RevertStatus.FAILED
            revert_request.error_message = str(e)
            self._update_ticket(revert_request, f"Revert failed: {str(e)}")
            self.completed_reverts.append(revert_request)
            self._save_revert_data()
            
            self.logger.error(f"Revert failed: {revert_id} - {e}")
            return False
    
    def _execute_git_revert(self, revert_request: RevertRequest) -> str:
        """Execute the actual git revert operation"""
        # This would integrate with GitHub/GitLab API
        # For now, return a mock PR ID
        return f"revert-pr-{int(time.time())}"
    
    def _create_investigation_ticket(self, revert_request: RevertRequest) -> str:
        """Create a high-priority investigation ticket"""
        # This would integrate with Jira/ServiceNow
        ticket_id = f"TICKET-{int(time.time())}"
        
        ticket_data = {
            'id': ticket_id,
            'title': f"Investigate AI Fix Revert: {revert_request.original_pr_id}",
            'description': f"Revert requested for AI-generated fix in {revert_request.repository}",
            'priority': revert_request.priority.value,
            'requester': revert_request.requester,
            'reason': revert_request.reason,
            'revert_id': revert_request.id
        }
        
        self.logger.info(f"Created investigation ticket: {ticket_id}")
        return ticket_id
    
    def _update_ticket(self, revert_request: RevertRequest, message: str):
        """Update the investigation ticket"""
        if revert_request.ticket_id:
            self.logger.info(f"Updated ticket {revert_request.ticket_id}: {message}")
    
    def _send_revert_notifications(self, revert_request: RevertRequest):
        """Send notifications about revert request"""
        notification = {
            'type': 'revert_request',
            'revert_id': revert_request.id,
            'repository': revert_request.repository,
            'priority': revert_request.priority.value,
            'requester': revert_request.requester
        }
        self.logger.info(f"Revert notification: {json.dumps(notification)}")
    
    def _save_revert_data(self):
        """Save revert data to storage"""
        try:
            import os
            data_file = os.path.join(self.storage_path, 'revert_data.json')
            
            data = {
                'pending_reverts': [asdict(r) for r in self.pending_reverts],
                'completed_reverts': [asdict(r) for r in self.completed_reverts],
                'last_updated': datetime.now().isoformat()
            }
            
            with open(data_file, 'w') as f:
                json.dump(data, f, indent=2)
                
        except Exception as e:
            self.logger.error(f"Failed to save revert data: {e}")
    
    def _load_revert_data(self):
        """Load revert data from storage"""
        try:
            import os
            data_file = os.path.join(self.storage_path, 'revert_data.json')
            
            if not os.path.exists(data_file):
                return
            
            with open(data_file, 'r') as f:
                data = json.load(f)
            
            self.pending_reverts = [
                RevertRequest(**item_data) 
                for item_data in data.get('pending_reverts', [])
            ]
            
            self.completed_reverts = [
                RevertRequest(**item_data) 
                for item_data in data.get('completed_reverts', [])
            ]
            
        except Exception as e:
            self.logger.error(f"Failed to load revert data: {e}")

# Global instance
_revert_manager = None

def get_revert_manager() -> AutoPRRevertManager:
    """Get the global revert manager instance"""
    global _revert_manager
    if _revert_manager is None:
        _revert_manager = AutoPRRevertManager()
    return _revert_manager

def create_revert_button(pr_data: Dict[str, Any], reason: str, requester: str) -> str:
    """Create a one-click revert button for an AI-generated PR"""
    manager = get_revert_manager()
    revert_id = manager.create_revert_request(pr_data, reason, requester)
    
    return f"""
    <div class="revert-button-container">
        <button onclick="executeRevert('{revert_id}')" 
                class="btn btn-danger revert-btn">
            🔄 Revert and Report
        </button>
        <div id="revert-status-{revert_id}" class="revert-status"></div>
    </div>
    """
