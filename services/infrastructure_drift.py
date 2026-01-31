#!/usr/bin/env python3
"""
Infrastructure Drift Detection Service - Compares IaC to live cloud state.
Detects when infrastructure changes don't match code and auto-remediates.
"""

import os
import json
import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel

app = FastAPI(title="Infrastructure Drift Detection", version="5.0.0")

# Configuration
CLOUD_PROVIDER = os.getenv("CLOUD_PROVIDER", "aws")  # aws, azure, gcp
FIX_ENGINE_SERVICE = os.getenv("FIX_ENGINE_SERVICE", "http://localhost:8011")
GITHUB_SERVICE = os.getenv("GITHUB_SERVICE", "http://localhost:8006")

class DriftType(Enum):
    SECURITY_MISCONFIGURATION = "security_misconfiguration"
    COMPLIANCE_VIOLATION = "compliance_violation"
    COST_ANOMALY = "cost_anomaly"
    ACCESS_CHANGE = "access_change"
    NETWORK_CHANGE = "network_change"

class DriftSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class DriftFinding(BaseModel):
    id: str
    resource_type: str
    resource_id: str
    drift_type: DriftType
    severity: DriftSeverity
    description: str
    code_state: Dict[str, Any]
    live_state: Dict[str, Any]
    detected_at: datetime
    auto_remediatable: bool
    remediation_code: Optional[str] = None

class DriftScanRequest(BaseModel):
    repository_path: str
    cloud_credentials: Dict[str, str]
    scan_scope: List[str] = ["all"]  # security, compliance, cost, access, network
    auto_remediate: bool = False

class DriftScanResponse(BaseModel):
    findings: List[DriftFinding]
    scan_time: float
    resources_scanned: int
    auto_remediated: int
    success: bool
    error: Optional[str] = None

class CloudProvider:
    """Base class for cloud provider integrations."""
    
    async def get_live_state(self, resource_type: str) -> Dict[str, Any]:
        """Get live state from cloud provider."""
        raise NotImplementedError
    
    async def apply_remediation(self, drift_finding: DriftFinding) -> bool:
        """Apply remediation to cloud resource."""
        raise NotImplementedError

class AWSProvider(CloudProvider):
    """AWS-specific provider implementation."""
    
    def __init__(self, credentials: Dict[str, str]):
        self.credentials = credentials
        self.client = httpx.AsyncClient(timeout=30.0)
    
    async def get_live_state(self, resource_type: str) -> Dict[str, Any]:
        """Get live state from AWS."""
        # In real implementation, this would use boto3
        mock_states = {
            "s3": {
                "bucket-1": {
                    "Bucket": "bucket-1",
                    "ACL": "public-read",  # Drift!
                    "Versioning": {"Status": "Enabled"},
                    "Logging": {"LoggingEnabled": False}
                },
                "bucket-2": {
                    "Bucket": "bucket-2",
                    "ACL": "private",
                    "Versioning": {"Status": "Enabled"},
                    "Logging": {"LoggingEnabled": True}
                }
            },
            "ec2": {
                "i-1234567890abcdef0": {
                    "InstanceId": "i-1234567890abcdef0",
                    "SecurityGroups": ["sg-12345"],
                    "PublicIpAddress": "1.2.3.4",  # Drift!
                    "IAMInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/ExampleInstanceProfile"}
                }
            },
            "iam": {
                "role-ExampleRole": {
                    "RoleName": "ExampleRole",
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "sts:AssumeRole"
                            }
                        ]
                    },
                    "AttachedPolicies": ["arn:aws:iam::aws:policy/AdministratorAccess"]  # Drift!
                }
            }
        }
        
        return mock_states.get(resource_type, {})
    
    async def apply_remediation(self, drift_finding: DriftFinding) -> bool:
        """Apply remediation to AWS resource."""
        # In real implementation, this would use boto3 to fix the drift
        print(f"Applying AWS remediation for {drift_finding.resource_id}")
        return True

class InfrastructureDriftService:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=60.0)
        self.providers: Dict[str, CloudProvider] = {}
        self.drift_history: List[DriftFinding] = []
    
    def get_provider(self, cloud_provider: str, credentials: Dict[str, str]) -> CloudProvider:
        """Get cloud provider instance."""
        if cloud_provider not in self.providers:
            if cloud_provider == "aws":
                self.providers[cloud_provider] = AWSProvider(credentials)
            else:
                raise ValueError(f"Unsupported cloud provider: {cloud_provider}")
        
        return self.providers[cloud_provider]
    
    async def scan_for_drift(self, request: DriftScanRequest) -> DriftScanResponse:
        """Scan for infrastructure drift."""
        start_time = datetime.now()
        
        try:
            # Get cloud provider
            provider = self.get_provider(CLOUD_PROVIDER, request.cloud_credentials)
            
            # Parse IaC code
            code_state = await self.parse_iac_code(request.repository_path)
            
            # Get live state
            live_state = await self.get_all_live_states(provider, code_state.keys())
            
            # Compare states and detect drift
            findings = await self.detect_drift(code_state, live_state)
            
            # Apply auto-remediation if requested
            auto_remediated = 0
            if request.auto_remediate:
                auto_remediated = await self.auto_remediate_findings(findings, provider)
            
            # Store findings
            self.drift_history.extend(findings)
            
            scan_time = (datetime.now() - start_time).total_seconds()
            resources_scanned = sum(len(state) for state in code_state.values())
            
            return DriftScanResponse(
                findings=findings,
                scan_time=scan_time,
                resources_scanned=resources_scanned,
                auto_remediated=auto_remediated,
                success=True
            )
        
        except Exception as e:
            return DriftScanResponse(
                findings=[],
                scan_time=(datetime.now() - start_time).total_seconds(),
                resources_scanned=0,
                auto_remediated=0,
                success=False,
                error=str(e)
            )
    
    async def parse_iac_code(self, repository_path: str) -> Dict[str, Dict[str, Any]]:
        """Parse IaC code to get desired state."""
        # In real implementation, this would parse Terraform, CloudFormation, etc.
        mock_code_state = {
            "s3": {
                "bucket-1": {
                    "Bucket": "bucket-1",
                    "ACL": "private",  # Code says private
                    "Versioning": {"Status": "Enabled"},
                    "Logging": {"LoggingEnabled": True}
                },
                "bucket-2": {
                    "Bucket": "bucket-2",
                    "ACL": "private",
                    "Versioning": {"Status": "Enabled"},
                    "Logging": {"LoggingEnabled": True}
                }
            },
            "ec2": {
                "i-1234567890abcdef0": {
                    "InstanceId": "i-1234567890abcdef0",
                    "SecurityGroups": ["sg-12345", "sg-67890"],  # Code says 2 SGs
                    "PublicIpAddress": None,  # Code says no public IP
                    "IAMInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/ExampleInstanceProfile"}
                }
            },
            "iam": {
                "role-ExampleRole": {
                    "RoleName": "ExampleRole",
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "sts:AssumeRole"
                            }
                        ]
                    },
                    "AttachedPolicies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"]  # Code says ReadOnly
                }
            }
        }
        
        return mock_code_state
    
    async def get_all_live_states(self, provider: CloudProvider, resource_types: List[str]) -> Dict[str, Dict[str, Any]]:
        """Get live states for all resource types."""
        live_state = {}
        
        for resource_type in resource_types:
            try:
                state = await provider.get_live_state(resource_type)
                live_state[resource_type] = state
            except Exception as e:
                print(f"Error getting live state for {resource_type}: {e}")
                live_state[resource_type] = {}
        
        return live_state
    
    async def detect_drift(self, code_state: Dict[str, Dict[str, Any]], live_state: Dict[str, Dict[str, Any]]) -> List[DriftFinding]:
        """Compare code and live states to detect drift."""
        findings = []
        
        for resource_type in code_state:
            code_resources = code_state.get(resource_type, {})
            live_resources = live_state.get(resource_type, {})
            
            # Check each resource
            for resource_id, code_config in code_resources.items():
                live_config = live_resources.get(resource_id)
                
                if not live_config:
                    # Resource exists in code but not in live state
                    continue
                
                # Compare configurations
                drift_issues = await self.compare_resource_configurations(
                    resource_type, resource_id, code_config, live_config
                )
                
                for issue in drift_issues:
                    finding = DriftFinding(
                        id=f"{resource_type}-{resource_id}-{issue['type']}",
                        resource_type=resource_type,
                        resource_id=resource_id,
                        drift_type=issue["drift_type"],
                        severity=issue["severity"],
                        description=issue["description"],
                        code_state=code_config,
                        live_state=live_config,
                        detected_at=datetime.now(),
                        auto_remediatable=issue["auto_remediatable"],
                        remediation_code=issue.get("remediation_code")
                    )
                    findings.append(finding)
        
        return findings
    
    async def compare_resource_configurations(self, resource_type: str, resource_id: str, code_config: Dict[str, Any], live_config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Compare resource configurations and identify drift."""
        issues = []
        
        if resource_type == "s3":
            # Check S3 bucket ACL
            code_acl = code_config.get("ACL", "private")
            live_acl = live_config.get("ACL", "private")
            
            if code_acl != live_acl and live_acl == "public-read":
                issues.append({
                    "type": "acl_drift",
                    "drift_type": DriftType.SECURITY_MISCONFIGURATION,
                    "severity": DriftSeverity.CRITICAL,
                    "description": f"S3 bucket {resource_id} is public-read but should be {code_acl}",
                    "auto_remediatable": True,
                    "remediation_code": f"aws s3api put-bucket-acl --bucket {resource_id} --acl {code_acl}"
                })
            
            # Check logging
            code_logging = code_config.get("Logging", {}).get("LoggingEnabled", False)
            live_logging = live_config.get("Logging", {}).get("LoggingEnabled", False)
            
            if code_logging != live_logging and not live_logging:
                issues.append({
                    "type": "logging_drift",
                    "drift_type": DriftType.COMPLIANCE_VIOLATION,
                    "severity": DriftSeverity.MEDIUM,
                    "description": f"S3 bucket {resource_id} has logging disabled but should be enabled",
                    "auto_remediatable": True,
                    "remediation_code": f"aws s3api put-bucket-logging --bucket {resource_id} --bucket-logging-status file://logging-config.json"
                })
        
        elif resource_type == "ec2":
            # Check public IP
            code_public_ip = code_config.get("PublicIpAddress")
            live_public_ip = live_config.get("PublicIpAddress")
            
            if code_public_ip != live_public_ip and live_public_ip:
                issues.append({
                    "type": "public_ip_drift",
                    "drift_type": DriftType.SECURITY_MISCONFIGURATION,
                    "severity": DriftSeverity.HIGH,
                    "description": f"EC2 instance {resource_id} has public IP {live_public_ip} but should not",
                    "auto_remediatable": True,
                    "remediation_code": f"aws ec2 modify-instance-attribute --instance-id {resource_id} --no-associate-public-ip-address"
                })
            
            # Check security groups
            code_sgs = set(code_config.get("SecurityGroups", []))
            live_sgs = set(live_config.get("SecurityGroups", []))
            
            if code_sgs != live_sgs:
                missing_sgs = code_sgs - live_sgs
                extra_sgs = live_sgs - code_sgs
                
                if missing_sgs or extra_sgs:
                    issues.append({
                        "type": "security_group_drift",
                        "drift_type": DriftType.SECURITY_MISCONFIGURATION,
                        "severity": DriftSeverity.HIGH,
                        "description": f"EC2 instance {resource_id} security groups mismatch. Missing: {list(missing_sgs)}, Extra: {list(extra_sgs)}",
                        "auto_remediatable": True,
                        "remediation_code": f"aws ec2 modify-instance-attribute --instance-id {resource_id} --groups {list(code_sgs)}"
                    })
        
        elif resource_type == "iam":
            # Check attached policies
            code_policies = set(code_config.get("AttachedPolicies", []))
            live_policies = set(live_config.get("AttachedPolicies", []))
            
            if code_policies != live_policies:
                extra_policies = live_policies - code_policies
                
                for policy in extra_policies:
                    if "Admin" in policy:
                        issues.append({
                            "type": "policy_drift",
                            "drift_type": DriftType.SECURITY_MISCONFIGURATION,
                            "severity": DriftSeverity.CRITICAL,
                            "description": f"IAM role {resource_id} has admin policy {policy} but should not",
                            "auto_remediatable": True,
                            "remediation_code": f"aws iam detach-role-policy --role-name {resource_id} --policy-arn {policy}"
                        })
        
        return issues
    
    async def auto_remediate_findings(self, findings: List[DriftFinding], provider: CloudProvider) -> int:
        """Auto-remediate drift findings."""
        remediated = 0
        
        for finding in findings:
            if finding.auto_remediatable and finding.severity in [DriftSeverity.CRITICAL, DriftSeverity.HIGH]:
                try:
                    success = await provider.apply_remediation(finding)
                    if success:
                        remediated += 1
                        print(f"Auto-remediated: {finding.description}")
                except Exception as e:
                    print(f"Failed to remediate {finding.id}: {e}")
        
        return remediated
    
    async def create_remediation_pr(self, findings: List[DriftFinding], repository_path: str) -> bool:
        """Create PR with remediation code."""
        try:
            # Generate remediation code
            remediation_code = await self.generate_remediation_code(findings)
            
            # Create PR via GitHub service
            pr_data = {
                "title": "🔧 Infrastructure Drift Remediation",
                "description": f"Auto-generated PR to fix {len(findings)} infrastructure drift issues",
                "files": {
                    "infrastructure/fixes.tf": remediation_code
                },
                "branch": f"drift-remediation-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
            }
            
            response = await self.client.post(
                f"{GITHUB_SERVICE}/create-pr",
                json=pr_data
            )
            
            return response.status_code == 200
        
        except Exception as e:
            print(f"Error creating remediation PR: {e}")
            return False
    
    async def generate_remediation_code(self, findings: List[DriftFinding]) -> str:
        """Generate Terraform code for remediation."""
        # In real implementation, this would generate proper IaC code
        remediation_blocks = []
        
        for finding in findings:
            if finding.remediation_code:
                remediation_blocks.append(f"# Fix for {finding.id}")
                remediation_blocks.append(f"# {finding.description}")
                remediation_blocks.append(f"# {finding.remediation_code}")
                remediation_blocks.append("")
        
        return "\n".join(remediation_blocks)

# Initialize service
drift_service = InfrastructureDriftService()

@app.post("/scan-drift", response_model=DriftScanResponse)
async def scan_drift(request: DriftScanRequest):
    """Scan for infrastructure drift."""
    return await drift_service.scan_for_drift(request)

@app.post("/remediate/{finding_id}")
async def remediate_finding(finding_id: str, background_tasks: BackgroundTasks):
    """Remediate a specific drift finding."""
    # Find the finding
    finding = None
    for f in drift_service.drift_history:
        if f.id == finding_id:
            finding = f
            break
    
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    
    # Schedule remediation
    background_tasks.add_task(remediate_single_finding, finding)
    
    return {"status": "scheduled", "finding_id": finding_id}

async def remediate_single_finding(finding: DriftFinding):
    """Remediate a single finding."""
    try:
        provider = drift_service.get_provider(CLOUD_PROVIDER, {})
        success = await provider.apply_remediation(finding)
        
        if success:
            print(f"Successfully remediated {finding.id}")
        else:
            print(f"Failed to remediate {finding.id}")
    
    except Exception as e:
        print(f"Error remediating {finding.id}: {e}")

@app.get("/findings")
async def get_findings():
    """Get all drift findings."""
    return {
        "findings": [finding.dict() for finding in drift_service.drift_history],
        "total_count": len(drift_service.drift_history)
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "infrastructure-drift",
        "findings_count": len(drift_service.drift_history),
        "providers_configured": len(drift_service.providers)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8015)
