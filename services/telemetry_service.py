"""
Opt-in Telemetry Service for Anonymized Threat Intelligence
Collects anonymized metadata about AI-generated vulnerabilities for real-time threat intelligence.
"""

import json
import hashlib
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from enum import Enum

class TelemetryLevel(Enum):
    MINIMAL = "minimal"  # Basic vulnerability patterns
    STANDARD = "standard"  # Include language and framework data
    DETAILED = "detailed"  # Include code patterns and context

@dataclass
class TelemetryEvent:
    """Represents an anonymized telemetry event"""
    event_id: str
    timestamp: datetime
    event_type: str  # 'vulnerability_detected', 'fix_generated', 'policy_violation'
    anonymized_data: Dict[str, Any]
    user_id_hash: str  # Hashed user identifier for deduplication
    version: str
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for transmission"""
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        return data

class TelemetryManager:
    """Manages opt-in telemetry collection and transmission"""
    
    def __init__(self, config_path: str = "/tmp/aisec_telemetry"):
        self.config_path = config_path
        self.logger = logging.getLogger(__name__)
        
        # Telemetry configuration
        self.enabled = False
        self.telemetry_level = TelemetryLevel.MINIMAL
        self.collection_endpoint = "https://telemetry.aisec.dev/api/v1/events"
        
        # In-memory cache for batching
        self.event_cache: List[TelemetryEvent] = []
        self.batch_size = 50
        self.flush_interval = 300  # 5 minutes
        
        # Statistics
        self.stats = {
            'events_collected': 0,
            'events_transmitted': 0,
            'last_transmission': None,
            'opt_in_date': None
        }
        
        # Load configuration
        self._load_config()
    
    def enable_telemetry(self, level: TelemetryLevel = TelemetryLevel.STANDARD) -> bool:
        """Enable telemetry collection with specified level"""
        try:
            self.enabled = True
            self.telemetry_level = level
            self.stats['opt_in_date'] = datetime.now().isoformat()
            
            self._save_config()
            self._record_event('telemetry_enabled', {
                'level': level.value,
                'version': self._get_version()
            })
            
            self.logger.info(f"Telemetry enabled with level: {level.value}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to enable telemetry: {e}")
            return False
    
    def disable_telemetry(self) -> bool:
        """Disable telemetry collection"""
        try:
            self.enabled = False
            
            # Flush remaining events
            self.flush_events()
            
            self._save_config()
            self.logger.info("Telemetry disabled")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to disable telemetry: {e}")
            return False
    
    def record_vulnerability(self, vulnerability_data: Dict[str, Any]) -> bool:
        """Record an anonymized vulnerability event"""
        if not self.enabled:
            return True
        
        try:
            anonymized = self._anonymize_vulnerability(vulnerability_data)
            
            event = TelemetryEvent(
                event_id=f"vuln_{int(datetime.now().timestamp())}_{hash(str(vulnerability_data)) % 10000}",
                timestamp=datetime.now(),
                event_type='vulnerability_detected',
                anonymized_data=anonymized,
                user_id_hash=self._get_user_hash(),
                version=self._get_version()
            )
            
            self._add_event_to_cache(event)
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to record vulnerability: {e}")
            return False
    
    def record_fix(self, fix_data: Dict[str, Any]) -> bool:
        """Record an anonymized fix event"""
        if not self.enabled:
            return True
        
        try:
            anonymized = self._anonymize_fix(fix_data)
            
            event = TelemetryEvent(
                event_id=f"fix_{int(datetime.now().timestamp())}_{hash(str(fix_data)) % 10000}",
                timestamp=datetime.now(),
                event_type='fix_generated',
                anonymized_data=anonymized,
                user_id_hash=self._get_user_hash(),
                version=self._get_version()
            )
            
            self._add_event_to_cache(event)
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to record fix: {e}")
            return False
    
    def record_policy_violation(self, policy_data: Dict[str, Any]) -> bool:
        """Record an anonymized policy violation event"""
        if not self.enabled:
            return True
        
        try:
            anonymized = self._anonymize_policy_violation(policy_data)
            
            event = TelemetryEvent(
                event_id=f"policy_{int(datetime.now().timestamp())}_{hash(str(policy_data)) % 10000}",
                timestamp=datetime.now(),
                event_type='policy_violation',
                anonymized_data=anonymized,
                user_id_hash=self._get_user_hash(),
                version=self._get_version()
            )
            
            self._add_event_to_cache(event)
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to record policy violation: {e}")
            return False
    
    def get_threat_intelligence(self, days: int = 7) -> Dict[str, Any]:
        """Get aggregated threat intelligence from collected data"""
        if not self.enabled:
            return {'error': 'Telemetry not enabled'}
        
        try:
            # This would query the telemetry API for aggregated data
            intelligence = {
                'top_vulnerability_types': [],
                'trending_patterns': [],
                'language_distribution': {},
                'severity_trends': {},
                'fix_success_rates': {},
                'collection_period': f"{days} days"
            }
            
            return intelligence
            
        except Exception as e:
            self.logger.error(f"Failed to get threat intelligence: {e}")
            return {'error': str(e)}
    
    def get_telemetry_status(self) -> Dict[str, Any]:
        """Get current telemetry status and statistics"""
        return {
            'enabled': self.enabled,
            'level': self.telemetry_level.value if self.enabled else None,
            'statistics': self.stats.copy(),
            'cached_events': len(self.event_cache),
            'privacy_note': "All data is anonymized and aggregated. No source code or sensitive information is collected."
        }
    
    def _anonymize_vulnerability(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Anonymize vulnerability data based on telemetry level"""
        anonymized = {
            'vulnerability_type': data.get('type', 'unknown'),
            'severity': data.get('severity', 'unknown'),
            'language': data.get('language', 'unknown'),
            'confidence': data.get('confidence', 0.0)
        }
        
        if self.telemetry_level in [TelemetryLevel.STANDARD, TelemetryLevel.DETAILED]:
            anonymized.update({
                'framework': data.get('framework', 'unknown'),
                'file_type': data.get('file_type', 'unknown'),
                'ai_generated': data.get('ai_generated', False)
            })
        
        if self.telemetry_level == TelemetryLevel.DETAILED:
            # Add pattern hashes (not actual code)
            if 'code_pattern' in data:
                pattern_hash = hashlib.sha256(data['code_pattern'].encode()).hexdigest()[:16]
                anonymized['pattern_hash'] = pattern_hash
            
            anonymized.update({
                'context_size': len(str(data.get('context', ''))),
                'dependencies_count': data.get('dependencies_count', 0)
            })
        
        return anonymized
    
    def _anonymize_fix(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Anonymize fix data based on telemetry level"""
        anonymized = {
            'fix_type': data.get('fix_type', 'unknown'),
            'success': data.get('success', False),
            'language': data.get('language', 'unknown'),
            'auto_applied': data.get('auto_applied', False)
        }
        
        if self.telemetry_level in [TelemetryLevel.STANDARD, TelemetryLevel.DETAILED]:
            anonymized.update({
                'fix_complexity': data.get('complexity', 'unknown'),
                'lines_changed': data.get('lines_changed', 0),
                'review_required': data.get('review_required', False)
            })
        
        if self.telemetry_level == TelemetryLevel.DETAILED:
            anonymized.update({
                'fix_pattern_hash': self._hash_pattern(data.get('fix_pattern', '')),
                'test_coverage': data.get('test_coverage', 0.0)
            })
        
        return anonymized
    
    def _anonymize_policy_violation(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Anonymize policy violation data"""
        anonymized = {
            'policy_name': self._hash_string(data.get('policy_name', 'unknown')),
            'severity': data.get('severity', 'unknown'),
            'action_taken': data.get('action_taken', 'unknown')
        }
        
        if self.telemetry_level in [TelemetryLevel.STANDARD, TelemetryLevel.DETAILED]:
            anonymized.update({
                'policy_category': data.get('category', 'unknown'),
                'auto_blocked': data.get('auto_blocked', False)
            })
        
        return anonymized
    
    def _add_event_to_cache(self, event: TelemetryEvent):
        """Add event to cache and flush if needed"""
        self.event_cache.append(event)
        self.stats['events_collected'] += 1
        
        if len(self.event_cache) >= self.batch_size:
            self.flush_events()
    
    def flush_events(self) -> bool:
        """Flush cached events to telemetry endpoint"""
        if not self.event_cache:
            return True
        
        try:
            events_to_send = self.event_cache.copy()
            self.event_cache.clear()
            
            # Send events to telemetry endpoint
            payload = {
                'events': [event.to_dict() for event in events_to_send],
                'client_version': self._get_version(),
                'timestamp': datetime.now().isoformat()
            }
            
            # In production, this would be an HTTP request
            self.logger.info(f"Flushing {len(events_to_send)} events to telemetry")
            
            self.stats['events_transmitted'] += len(events_to_send)
            self.stats['last_transmission'] = datetime.now().isoformat()
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to flush events: {e}")
            return False
    
    def _record_event(self, event_type: str, data: Dict[str, Any]):
        """Record a telemetry system event"""
        event = TelemetryEvent(
            event_id=f"sys_{int(datetime.now().timestamp())}",
            timestamp=datetime.now(),
            event_type=event_type,
            anonymized_data=data,
            user_id_hash=self._get_user_hash(),
            version=self._get_version()
        )
        
        self._add_event_to_cache(event)
    
    def _get_user_hash(self) -> str:
        """Generate a consistent anonymous user identifier"""
        # Use machine ID or other stable identifier
        import uuid
        machine_id = str(uuid.getnode())
        return hashlib.sha256(machine_id.encode()).hexdigest()[:16]
    
    def _hash_string(self, text: str) -> str:
        """Hash a string for anonymization"""
        return hashlib.sha256(text.encode()).hexdigest()[:16]
    
    def _hash_pattern(self, pattern: str) -> str:
        """Hash a code pattern"""
        if not pattern:
            return "empty"
        return hashlib.sha256(pattern.encode()).hexdigest()[:16]
    
    def _get_version(self) -> str:
        """Get current AISec version"""
        return "1.0.0-ga"
    
    def _save_config(self):
        """Save telemetry configuration"""
        try:
            import os
            config_file = os.path.join(self.config_path, 'telemetry_config.json')
            os.makedirs(self.config_path, exist_ok=True)
            
            config = {
                'enabled': self.enabled,
                'telemetry_level': self.telemetry_level.value,
                'statistics': self.stats
            }
            
            with open(config_file, 'w') as f:
                json.dump(config, f, indent=2)
                
        except Exception as e:
            self.logger.error(f"Failed to save telemetry config: {e}")
    
    def _load_config(self):
        """Load telemetry configuration"""
        try:
            import os
            config_file = os.path.join(self.config_path, 'telemetry_config.json')
            
            if not os.path.exists(config_file):
                return
            
            with open(config_file, 'r') as f:
                config = json.load(f)
            
            self.enabled = config.get('enabled', False)
            level_str = config.get('telemetry_level', 'minimal')
            self.telemetry_level = TelemetryLevel(level_str)
            self.stats.update(config.get('statistics', {}))
            
        except Exception as e:
            self.logger.error(f"Failed to load telemetry config: {e}")

# Global instance
_telemetry_manager = None

def get_telemetry_manager() -> TelemetryManager:
    """Get the global telemetry manager instance"""
    global _telemetry_manager
    if _telemetry_manager is None:
        _telemetry_manager = TelemetryManager()
    return _telemetry_manager

def record_vulnerability_telemetry(data: Dict[str, Any]) -> bool:
    """Convenience function to record vulnerability telemetry"""
    manager = get_telemetry_manager()
    return manager.record_vulnerability(data)

def record_fix_telemetry(data: Dict[str, Any]) -> bool:
    """Convenience function to record fix telemetry"""
    manager = get_telemetry_manager()
    return manager.record_fix(data)
