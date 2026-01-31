#!/usr/bin/env python3
"""
CISO Command Center - Governance dashboard with regulatory mapping.
Translates security findings into business risk and compliance status.
"""

import os
import json
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="CISO Command Center", version="6.0.0")

# Configuration
HYBRID_SERVICE = os.getenv("HYBRID_SERVICE", "http://localhost:8004")
POLICY_SERVICE = os.getenv("POLICY_SERVICE", "http://localhost:8008")
KG_SERVICE = os.getenv("KG_SERVICE", "http://localhost:8003")

class ComplianceFramework(Enum):
    OWASP_TOP_10 = "owasp_top_10"
    OWASP_TOP_10_LLM = "owasp_top_10_llm"
    EU_AI_ACT = "eu_ai_act"
    SOC2 = "soc2"
    ISO27001 = "iso27001"
    GDPR = "gdpr"
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"

class RiskLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class BusinessImpact(Enum):
    FINANCIAL = "financial"
    REPUTATIONAL = "reputational"
    OPERATIONAL = "operational"
    LEGAL = "legal"
    COMPLIANCE = "compliance"

class ComplianceMapping(BaseModel):
    framework: ComplianceFramework
    control_id: str
    control_title: str
    category: str
    requirement: str
    finding_types: List[str]

class RiskAssessment(BaseModel):
    finding_id: str
    title: str
    risk_level: RiskLevel
    business_impact: BusinessImpact
    financial_exposure: float
    likelihood: float
    risk_score: float
    affected_systems: List[str]
    affected_data_types: List[str]
    compliance_mappings: List[ComplianceMapping]

class BlastRadiusAnalysis(BaseModel):
    sensitive_sink_id: str
    sink_type: str
    data_classification: str
    exposure_level: float  # 0.0-1.0
    reachable_from_public: bool
    reachable_from_internal: bool
    affected_applications: List[str]
    affected_apis: List[str]
    exploitation_paths: List[Dict[str, Any]]

class GovernanceDashboard(BaseModel):
    overall_risk_score: float
    total_findings: int
    critical_findings: int
    high_findings: int
    compliance_status: Dict[str, Any]
    blast_radius_analysis: List[BlastRadiusAnalysis]
    risk_trends: List[Dict[str, Any]]
    remediation_status: Dict[str, Any]
    executive_summary: str

class CISOCommandCenter:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
        self.compliance_mappings = self.load_compliance_mappings()
        self.risk_assessments: List[RiskAssessment] = []
        
    def load_compliance_mappings(self) -> Dict[ComplianceFramework, List[ComplianceMapping]]:
        """Load compliance framework mappings."""
        return {
            ComplianceFramework.OWASP_TOP_10_LLM: [
                ComplianceMapping(
                    framework=ComplianceFramework.OWASP_TOP_10_LLM,
                    control_id="LLM01",
                    control_title="LLM Injection Prevention",
                    category="Input Validation",
                    requirement="Validate and sanitize all inputs to LLM systems",
                    finding_types=["prompt_injection", "prompt_leakage", "jailbreak"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.OWASP_TOP_10_LLM,
                    control_id="LLM02",
                    control_title="Output Validation",
                    category="Output Sanitization",
                    requirement="Validate and sanitize all outputs from LLM systems",
                    finding_types=["data_leakage", "unintended_code_generation", "hallucination"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.OWASP_TOP_10_LLM,
                    control_id="LLM03",
                    control_title="Model Security",
                    category="Model Protection",
                    requirement="Secure LLM models against unauthorized access and manipulation",
                    finding_types=["model_extraction", "model_poisoning", "adversarial_attacks"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.OWASP_TOP_10_LLM,
                    control_id="LLM04",
                    control_title="Supply Chain Security",
                    category="Dependency Management",
                    requirement="Secure the LLM supply chain against malicious dependencies",
                    finding_types=["hallucinated_packages", "typosquatting", "compromised_dependencies"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.OWASP_TOP_10_LLM,
                    control_id="LLM05",
                    control_title="Data Privacy",
                    category="Privacy Protection",
                    requirement="Protect sensitive data in LLM training and inference",
                    finding_types=["pii_leakage", "data_exfiltration", "privacy_violations"]
                )
            ],
            ComplianceFramework.EU_AI_ACT: [
                ComplianceMapping(
                    framework=ComplianceFramework.EU_AI_ACT,
                    control_id="AIA-01",
                    control_title="Risk Management",
                    category="Risk Assessment",
                    requirement="Implement comprehensive risk management for AI systems",
                    finding_types=["unidentified_risks", "inadequate_testing", "lack_of_monitoring"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.EU_AI_ACT,
                    control_id="AIA-02",
                    control_title="Data Governance",
                    category="Data Protection",
                    requirement="Ensure proper data governance for AI training data",
                    finding_types=["unauthorized_data_use", "lack_of_consent", "data_quality_issues"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.EU_AI_ACT,
                    control_id="AIA-03",
                    control_title="Transparency",
                    category="Documentation",
                    requirement="Provide clear documentation for AI system capabilities and limitations",
                    finding_types=["lack_of_documentation", "misleading_claims", "inadequate_disclosure"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.EU_AI_ACT,
                    control_id="AIA-04",
                    control_title="Human Oversight",
                    category="Human Control",
                    requirement="Ensure appropriate human oversight of AI systems",
                    finding_types=["lack_of_human_review", "excessive_automation", "inadequate_controls"]
                )
            ],
            ComplianceFramework.SOC2: [
                ComplianceMapping(
                    framework=ComplianceFramework.SOC2,
                    control_id="CC2.1",
                    control_title="Inventory of Information Assets",
                    category="Asset Management",
                    requirement="Maintain inventory of all information assets",
                    finding_types=["untracked_assets", "unauthorized_systems", "asset_classification_issues"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.SOC2,
                    control_id="CC6.1",
                    control_title="Logical Access Controls",
                    category="Access Control",
                    requirement="Implement logical access controls",
                    finding_types=["access_control_violations", "excessive_permissions", "lack_of_authentication"]
                ),
                ComplianceMapping(
                    framework=ComplianceFramework.SOC2,
                    control_id="CC7.1",
                    control_title="Change Management",
                    category="Change Management",
                    requirement="Implement change management procedures",
                    finding_types=["unauthorized_changes", "lack_of_testing", "inadequate_review"]
                )
            ]
        }
    
    async def generate_governance_dashboard(self) -> GovernanceDashboard:
        """Generate comprehensive governance dashboard."""
        try:
            # Get recent findings from hybrid analysis
            findings = await self.get_recent_findings()
            
            # Perform risk assessments
            risk_assessments = await self.perform_risk_assessments(findings)
            
            # Analyze blast radius
            blast_radius = await self.analyze_blast_radius()
            
            # Calculate compliance status
            compliance_status = await self.calculate_compliance_status(risk_assessments)
            
            # Generate risk trends
            risk_trends = await self.calculate_risk_trends()
            
            # Calculate remediation status
            remediation_status = await self.calculate_remediation_status(findings)
            
            # Generate executive summary
            executive_summary = self.generate_executive_summary(findings, risk_assessments, compliance_status)
            
            # Calculate overall risk score
            overall_risk_score = self.calculate_overall_risk_score(risk_assessments)
            
            return GovernanceDashboard(
                overall_risk_score=overall_risk_score,
                total_findings=len(findings),
                critical_findings=len([f for f in findings if f.get("severity") == "critical"]),
                high_findings=len([f for f in findings if f.get("severity") == "high"]),
                compliance_status=compliance_status,
                blast_radius_analysis=blast_radius,
                risk_trends=risk_trends,
                remediation_status=remediation_status,
                executive_summary=executive_summary
            )
        
        except Exception as e:
            return GovernanceDashboard(
                overall_risk_score=0.0,
                total_findings=0,
                critical_findings=0,
                high_findings=0,
                compliance_status={},
                blast_radius_analysis=[],
                risk_trends=[],
                remediation_status={},
                executive_summary=f"Error generating dashboard: {str(e)}"
            )
    
    async def get_recent_findings(self) -> List[Dict[str, Any]]:
        """Get recent security findings."""
        try:
            response = await self.client.get(f"{HYBRID_SERVICE}/findings")
            if response.status_code == 200:
                data = response.json()
                return data.get("findings", [])
            return []
        except Exception as e:
            print(f"Error getting findings: {e}")
            return []
    
    async def perform_risk_assessments(self, findings: List[Dict[str, Any]]) -> List[RiskAssessment]:
        """Perform risk assessments for findings."""
        assessments = []
        
        for finding in findings:
            assessment = await self.assess_finding_risk(finding)
            assessments.append(assessment)
        
        return assessments
    
    async def assess_finding_risk(self, finding: Dict[str, Any]) -> RiskAssessment:
        """Assess risk for a single finding."""
        # Extract finding details
        finding_id = finding.get("id", "unknown")
        title = finding.get("title", "Unknown Finding")
        severity = finding.get("severity", "medium")
        
        # Map severity to risk level
        risk_level_map = {
            "critical": RiskLevel.CRITICAL,
            "high": RiskLevel.HIGH,
            "medium": RiskLevel.MEDIUM,
            "low": RiskLevel.LOW
        }
        
        risk_level = risk_level_map.get(severity, RiskLevel.MEDIUM)
        
        # Determine business impact
        business_impact = await self.determine_business_impact(finding)
        
        # Calculate financial exposure
        financial_exposure = await self.calculate_financial_exposure(finding, business_impact)
        
        # Calculate likelihood
        likelihood = await self.calculate_likelihood(finding)
        
        # Calculate risk score
        risk_score = self.calculate_risk_score(risk_level, business_impact, likelihood, financial_exposure)
        
        # Get affected systems and data types
        affected_systems = await self.get_affected_systems(finding)
        affected_data_types = await self.get_affected_data_types(finding)
        
        # Map to compliance frameworks
        compliance_mappings = await self.map_to_compliance(finding)
        
        return RiskAssessment(
            finding_id=finding_id,
            title=title,
            risk_level=risk_level,
            business_impact=business_impact,
            financial_exposure=financial_exposure,
            likelihood=likelihood,
            risk_score=risk_score,
            affected_systems=affected_systems,
            affected_data_types=affected_data_types,
            compliance_mappings=compliance_mappings
        )
    
    async def determine_business_impact(self, finding: Dict[str, Any]) -> BusinessImpact:
        """Determine business impact of a finding."""
        # Check for sensitive data exposure
        description = finding.get("description", "").lower()
        file_path = finding.get("file_path", "").lower()
        
        if any(keyword in description or file_path for keyword in ["payment", "financial", "billing", "transaction"]):
            return BusinessImpact.FINANCIAL
        
        if any(keyword in description or file_path for keyword in ["customer", "user", "personal", "reputation"]):
            return BusinessImpact.REPUTATIONAL
        
        if any(keyword in description or file_path for keyword in ["admin", "system", "infrastructure", "operational"]):
            return BusinessImpact.OPERATIONAL
        
        if any(keyword in description or file_path for keyword in ["compliance", "regulation", "legal", "privacy"]):
            return BusinessImpact.LEGAL
        
        return BusinessImpact.COMPLIANCE
    
    async def calculate_financial_exposure(self, finding: Dict[str, Any], business_impact: BusinessImpact) -> float:
        """Calculate potential financial exposure."""
        base_exposures = {
            BusinessImpact.FINANCIAL: 1000000,  # $1M
            BusinessImpact.REPUTATIONAL: 500000,   # $500K
            BusinessImpact.OPERATIONAL: 250000,   # $250K
            BusinessImpact.LEGAL: 750000,        # $750K
            BusinessImpact.COMPLIANCE: 100000     # $100K
        }
        
        # Adjust based on severity
        severity_multipliers = {
            "critical": 3.0,
            "high": 2.0,
            "medium": 1.0,
            "low": 0.5
        }
        
        severity = finding.get("severity", "medium")
        multiplier = severity_multipliers.get(severity, 1.0)
        
        return base_exposures.get(business_impact, 100000) * multiplier
    
    async def calculate_likelihood(self, finding: Dict[str, Any]) -> float:
        """Calculate likelihood of exploitation."""
        # Factors affecting likelihood
        factors = {
            "public_exposure": 0.8,
            "known_exploit": 0.9,
            "easy_exploit": 0.7,
            "complex_exploit": 0.3,
            "no_exploit": 0.1
        }
        
        # Determine likelihood based on finding characteristics
        likelihood = 0.5  # Default
        
        description = finding.get("description", "").lower()
        
        if "public" in description or "api" in description:
            likelihood = max(likelihood, factors["public_exposure"])
        
        if "exploit" in description:
            likelihood = max(likelihood, factors["known_exploit"])
        
        if "simple" in description or "easy" in description:
            likelihood = max(likelihood, factors["easy_exploit"])
        
        if "complex" in description:
            likelihood = min(likelihood, factors["complex_exploit"])
        
        return likelihood
    
    def calculate_risk_score(self, risk_level: RiskLevel, business_impact: BusinessImpact, likelihood: float, financial_exposure: float) -> float:
        """Calculate overall risk score."""
        # Risk score components
        risk_level_scores = {
            RiskLevel.CRITICAL: 9.0,
            RiskLevel.HIGH: 7.0,
            RiskLevel.MEDIUM: 5.0,
            RiskLevel.LOW: 3.0
        }
        
        impact_scores = {
            BusinessImpact.FINANCIAL: 9.0,
            BusinessImpact.REPUTATIONAL: 8.0,
            BusinessImpact.LEGAL: 8.0,
            BusinessImpact.OPERATIONAL: 6.0,
            BusinessImpact.COMPLIANCE: 4.0
        }
        
        # Weighted risk score
        risk_score = (
            risk_level_scores[risk_level] * 0.3 +
            impact_scores[business_impact] * 0.3 +
            likelihood * 10 * 0.2 +
            min(financial_exposure / 100000, 10) * 0.2
        )
        
        return min(risk_score, 10.0)
    
    async def get_affected_systems(self, finding: Dict[str, Any]) -> List[str]:
        """Get list of affected systems."""
        # Extract from file path and context
        file_path = finding.get("file_path", "")
        
        systems = []
        if "payment" in file_path.lower():
            systems.append("Payment System")
        if "user" in file_path.lower():
            systems.append("User Management System")
        if "admin" in file_path.lower():
            systems.append("Admin Panel")
        if "api" in file_path.lower():
            systems.append("API Gateway")
        
        return systems or ["Unknown System"]
    
    async def get_affected_data_types(self, finding: Dict[str, Any]) -> List[str]:
        """Get list of affected data types."""
        description = finding.get("description", "").lower()
        file_path = finding.get("file_path", "").lower()
        
        data_types = []
        
        if any(keyword in description or file_path for keyword in ["password", "credential", "secret", "key"]):
            data_types.append("Credentials")
        
        if any(keyword in description or file_path for keyword in ["email", "phone", "personal", "pii"]):
            data_types.append("PII")
        
        if any(keyword in description or file_path for keyword in ["payment", "card", "financial", "transaction"]):
            data_types.append("Financial Data")
        
        if any(keyword in description or file_path for keyword in ["health", "medical", "patient"]):
            data_types.append("Health Information")
        
        return data_types or ["Unknown Data Type"]
    
    async def map_to_compliance(self, finding: Dict[str, Any]) -> List[ComplianceMapping]:
        """Map finding to compliance frameworks."""
        mappings = []
        finding_type = finding.get("title", "").lower()
        description = finding.get("description", "").lower()
        
        # Map to OWASP Top 10 for LLM
        llm_mappings = self.compliance_mappings.get(ComplianceFramework.OWASP_TOP_10_LLM, [])
        for mapping in llm_mappings:
            if any(ft in finding_type or ft in description for ft in mapping.finding_types):
                mappings.append(mapping)
        
        # Map to EU AI Act
        eu_ai_mappings = self.compliance_mappings.get(ComplianceFramework.EU_AI_ACT, [])
        for mapping in eu_ai_mappings:
            if any(ft in finding_type or ft in description for ft in mapping.finding_types):
                mappings.append(mapping)
        
        # Map to SOC2
        soc2_mappings = self.compliance_mappings.get(ComplianceFramework.SOC2, [])
        for mapping in soc2_mappings:
            if any(ft in finding_type or ft in description for ft in mapping.finding_types):
                mappings.append(mapping)
        
        return mappings
    
    async def analyze_blast_radius(self) -> List[BlastRadiusAnalysis]:
        """Analyze blast radius for sensitive sinks."""
        try:
            # Get sensitive sinks from knowledge graph
            response = await self.client.get(f"{KG_SERVICE}/sensitive-sinks")
            if response.status_code == 200:
                sinks = response.json().get("sinks", [])
                
                analyses = []
                for sink in sinks:
                    analysis = await self.analyze_sink_exposure(sink)
                    analyses.append(analysis)
                
                return analyses
            return []
        except Exception as e:
            print(f"Error analyzing blast radius: {e}")
            return []
    
    async def analyze_sink_exposure(self, sink: Dict[str, Any]) -> BlastRadiusAnalysis:
        """Analyze exposure for a specific sensitive sink."""
        sink_id = sink.get("id", "unknown")
        sink_type = sink.get("type", "unknown")
        data_classification = sink.get("classification", "public")
        
        # Calculate exposure level
        exposure_level = await self.calculate_exposure_level(sink)
        
        # Check reachability
        reachable_from_public = await self.check_public_reachability(sink)
        reachable_from_internal = await self.check_internal_reachability(sink)
        
        # Get affected applications and APIs
        affected_apps = await self.get_affected_applications(sink)
        affected_apis = await self.get_affected_apis(sink)
        
        # Identify exploitation paths
        exploitation_paths = await self.identify_exploitation_paths(sink)
        
        return BlastRadiusAnalysis(
            sensitive_sink_id=sink_id,
            sink_type=sink_type,
            data_classification=data_classification,
            exposure_level=exposure_level,
            reachable_from_public=reachable_from_public,
            reachable_from_internal=reachable_from_internal,
            affected_applications=affected_apps,
            affected_apis=affected_apis,
            exploitation_paths=exploitation_paths
        )
    
    async def calculate_exposure_level(self, sink: Dict[str, Any]) -> float:
        """Calculate exposure level for a sensitive sink."""
        # Factors affecting exposure
        factors = {
            "public_api": 0.9,
            "internal_api": 0.6,
            "internal_function": 0.3,
            "private_function": 0.1
        }
        
        # Simplified calculation
        return factors.get("public_api", 0.5)
    
    async def check_public_reachability(self, sink: Dict[str, Any]) -> bool:
        """Check if sink is reachable from public APIs."""
        # In real implementation, this would query the knowledge graph
        return True  # Simplified for demo
    
    async def check_internal_reachability(self, sink: Dict[str, Any]) -> bool:
        """Check if sink is reachable from internal systems."""
        # In real implementation, this would query the knowledge graph
        return True  # Simplified for demo
    
    async def get_affected_applications(self, sink: Dict[str, Any]) -> List[str]:
        """Get applications affected by the sink."""
        # In real implementation, this would query the knowledge graph
        return ["Web Application", "Mobile App", "API Gateway"]
    
    async def get_affected_apis(self, sink: Dict[str, Any]) -> List[str]:
        """Get APIs that can reach the sink."""
        # In real implementation, this would query the knowledge graph
        return ["/api/users", "/api/admin", "/api/payments"]
    
    async def identify_exploitation_paths(self, sink: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Identify potential exploitation paths to the sink."""
        return [
            {
                "path": "Public API → Business Logic → Sensitive Sink",
                "complexity": "Medium",
                "likelihood": "High"
            },
            {
                "path": "Internal API → Direct Access → Sensitive Sink",
                "complexity": "Low",
                "likelihood": "Medium"
            }
        ]
    
    async def calculate_compliance_status(self, risk_assessments: List[RiskAssessment]) -> Dict[str, Any]:
        """Calculate overall compliance status."""
        compliance_status = {}
        
        for framework, mappings in self.compliance_mappings.items():
            total_controls = len(mappings)
            compliant_controls = 0
            
            for assessment in risk_assessments:
                for mapping in assessment.compliance_mappings:
                    if mapping.framework == framework:
                        compliant_controls += 1
            
            compliance_percentage = (compliant_controls / (total_controls * len(risk_assessments))) * 100 if total_controls > 0 else 0
            
            compliance_status[framework.value] = {
                "compliance_percentage": compliance_percentage,
                "total_controls": total_controls,
                "compliant_controls": compliant_controls,
                "status": "Compliant" if compliance_percentage >= 90 else "Non-Compliant"
            }
        
        return compliance_status
    
    async def calculate_risk_trends(self) -> List[Dict[str, Any]]:
        """Calculate risk trends over time."""
        # Mock trend data
        return [
            {"date": "2024-01-01", "risk_score": 7.2, "findings": 45},
            {"date": "2024-01-08", "risk_score": 6.8, "findings": 38},
            {"date": "2024-01-15", "risk_score": 6.5, "findings": 32},
            {"date": "2024-01-22", "risk_score": 6.1, "findings": 28},
            {"date": "2024-01-29", "risk_score": 5.8, "findings": 25}
        ]
    
    async def calculate_remediation_status(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate remediation status."""
        total_findings = len(findings)
        remediated_findings = len([f for f in findings if f.get("status") == "remediated"])
        in_progress_findings = len([f for f in findings if f.get("status") == "in_progress"])
        
        return {
            "total_findings": total_findings,
            "remediated_findings": remediated_findings,
            "in_progress_findings": in_progress_findings,
            "pending_findings": total_findings - remediated_findings - in_progress_findings,
            "remediation_rate": (remediated_findings / total_findings * 100) if total_findings > 0 else 0
        }
    
    def generate_executive_summary(self, findings: List[Dict[str, Any]], risk_assessments: List[RiskAssessment], compliance_status: Dict[str, Any]) -> str:
        """Generate executive summary for CISO dashboard."""
        critical_findings = len([f for f in findings if f.get("severity") == "critical"])
        high_findings = len([f for f in findings if f.get("severity") == "high"])
        
        avg_risk_score = sum(a.risk_score for a in risk_assessments) / len(risk_assessments) if risk_assessments else 0
        
        compliance_rate = sum(status["compliance_percentage"] for status in compliance_status.values()) / len(compliance_status) if compliance_status else 0
        
        summary = f"""
## Executive Summary

### Risk Overview
- **Overall Risk Score**: {avg_risk_score:.1f}/10
- **Critical Findings**: {critical_findings}
- **High Risk Findings**: {high_findings}
- **Total Findings**: {len(findings)}

### Compliance Status
- **Overall Compliance Rate**: {compliance_rate:.1f}%
- **OWASP Top 10 for LLM**: {compliance_status.get('owasp_top_10_llm', {}).get('status', 'Unknown')}
- **EU AI Act**: {compliance_status.get('eu_ai_act', {}).get('status', 'Unknown')}
- **SOC2**: {compliance_status.get('soc2', {}).get('status', 'Unknown')}

### Key Concerns
{"High risk level requires immediate attention" if avg_risk_score > 7 else "Risk level is manageable"}
{"Multiple compliance frameworks require attention" if compliance_rate < 80 else "Compliance status is good"}

### Recommendations
{"Focus on remediating critical findings first" if critical_findings > 0 else "Continue monitoring"}
{"Implement additional controls for compliance frameworks" if compliance_rate < 90 else "Maintain current compliance posture"}
"""
        
        return summary
    
    def calculate_overall_risk_score(self, risk_assessments: List[RiskAssessment]) -> float:
        """Calculate overall risk score."""
        if not risk_assessments:
            return 0.0
        
        return sum(a.risk_score for a in risk_assessments) / len(risk_assessments)

# Initialize CISO Command Center
ciso_center = CISOCommandCenter()

@app.get("/dashboard", response_model=GovernanceDashboard)
async def get_governance_dashboard():
    """Get comprehensive governance dashboard."""
    return await ciso_center.generate_governance_dashboard()

@app.get("/compliance-mappings")
async def get_compliance_mappings():
    """Get all compliance framework mappings."""
    return {
        framework.value: [mapping.dict() for mapping in mappings]
        for framework, mappings in ciso_center.compliance_mappings.items()
    }

@app.get("/risk-assessments")
async def get_risk_assessments():
    """Get all risk assessments."""
    return {
        "assessments": [assessment.dict() for assessment in ciso_center.risk_assessments]
    }

@app.post("/assess-finding")
async def assess_finding(finding: Dict[str, Any]):
    """Assess risk for a specific finding."""
    assessment = await ciso_center.assess_finding_risk(finding)
    ciso_center.risk_assessments.append(assessment)
    return {"assessment": assessment.dict()}

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "ciso-command-center",
        "compliance_frameworks": len(ciso_center.compliance_mappings),
        "risk_assessments": len(ciso_center.risk_assessments)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8019)
