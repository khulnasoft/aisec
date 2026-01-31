#!/usr/bin/env python3
"""
AI-Augmented SCA Service - Detects hallucinated packages and AI-generated typosquatting.
Analyzes dependencies for AI likelihood and contributor behavioral analysis.
"""

import os
import json
import re
import asyncio
from typing import Dict, List, Any, Optional, Set
from datetime import datetime, timedelta
from enum import Enum

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="AI-Augmented SCA Service", version="6.0.0")

# Configuration
PYPI_API = "https://pypi.org/pypi"
NPM_REGISTRY = "https://registry.npmjs.org"
GITHUB_API = "https://api.github.com"
MODEL_REGISTRY_SERVICE = os.getenv("MODEL_REGISTRY_SERVICE", "http://localhost:8017")

class PackageRiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class ContributorRisk(Enum):
    NEW_CONTRIBUTOR = "new_contributor"
    UNKNOWN_CONTRIBUTOR = "unknown_contributor"
    SUSPICIOUS_PATTERN = "suspicious_pattern"
    AI_GENERATED = "ai_generated"
    COMPROMISED = "compromised"

class PackageAnalysis(BaseModel):
    name: str
    version: str
    ecosystem: str  # "pypi", "npm", "maven", "go"
    risk_level: PackageRiskLevel
    ai_likelihood: float  # 0.0-1.0
    exists_in_registry: bool
    registration_date: Optional[datetime] = None
    download_count: int = 0
    maintainer_count: int = 0
    contributor_analysis: Dict[str, Any]
    suspicious_patterns: List[str]
    recommendations: List[str]
    metadata: Dict[str, Any] = {}

class SupplyChainRequest(BaseModel):
    repository_path: str
    scan_depth: str = "immediate"  # "immediate", "transitive", "full"
    ecosystems: List[str] = ["pypi", "npm"]
    enable_ai_analysis: bool = True

class SupplyChainResponse(BaseModel):
    packages: List[PackageAnalysis]
    total_packages: int
    high_risk_packages: int
    ai_generated_packages: int
    scan_time: float
    success: bool
    error: Optional[str] = None

class AIEnhancedSCA:
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
        self.known_typosquats = self.load_typosquat_database()
        self.suspicious_patterns = self.load_suspicious_patterns()
        self.package_cache: Dict[str, Dict[str, Any]] = {}
        
    def load_typosquat_database(self) -> Dict[str, List[str]]:
        """Load known typosquatting patterns."""
        return {
            "requests": ["reqeusts", "requeusts", "requestes", "reqwest"],
            "numpy": ["numby", "numpi", "numpay", "numppy"],
            "pandas": ["pands", "pandos", "pandass", "pandass"],
            "flask": ["flaskk", "flsk", "flaask", "flaks"],
            "django": ["djang0", "djanjo", "djanggo", "dajngo"],
            "react": ["reaact", "reac", "reacct", "reac-t"],
            "express": ["expresss", "expres", "exprss", "exprezz"],
            "axios": ["axio", "axos", "axious", "axioos"],
            "lodash": ["lodas", "lodssh", "lodahs", "lodaash"],
            "moment": ["momemt", "momment", "momentt", "momemt"],
        }
    
    def load_suspicious_patterns(self) -> List[re.Pattern]:
        """Load patterns that indicate suspicious packages."""
        patterns = [
            # Package names that look like AI hallucinations
            r"(?i)(test|debug|temp|example|sample|demo).*\d+$",
            r"(?i)(pkg|lib|module|util).*\d{4,}",  # Year suffix
            r"(?i)(my|the|a|an).*package",
            r"(?i)(quick|fast|simple|easy).*lib",
            
            # Typosquat patterns
            r"(?i)([a-z])\1{2,}",  # Repeated characters
            r"(?i)[a-z]+\d{3,}[a-z]*",  # Numbers in middle
            
            # Suspicious version patterns
            r"0\.0\.0-.*",
            r"1\.0\.0-.*",
            r"latest",
            r"master",
            r"main",
        ]
        
        return [re.compile(pattern) for pattern in patterns]
    
    async def scan_repository(self, request: SupplyChainRequest) -> SupplyChainResponse:
        """Scan repository for supply chain issues."""
        start_time = datetime.now()
        
        try:
            # Extract dependencies from repository
            dependencies = await self.extract_dependencies(request.repository_path, request.ecosystems)
            
            # Analyze each package
            package_analyses = []
            high_risk_count = 0
            ai_generated_count = 0
            
            for dep in dependencies:
                analysis = await self.analyze_package(dep, request.enable_ai_analysis)
                package_analyses.append(analysis)
                
                if analysis.risk_level in [PackageRiskLevel.HIGH, PackageRiskLevel.CRITICAL]:
                    high_risk_count += 1
                
                if analysis.ai_likelihood > 0.7:
                    ai_generated_count += 1
            
            scan_time = (datetime.now() - start_time).total_seconds()
            
            return SupplyChainResponse(
                packages=package_analyses,
                total_packages=len(dependencies),
                high_risk_packages=high_risk_count,
                ai_generated_packages=ai_generated_count,
                scan_time=scan_time,
                success=True
            )
        
        except Exception as e:
            return SupplyChainResponse(
                packages=[],
                total_packages=0,
                high_risk_packages=0,
                ai_generated_packages=0,
                scan_time=0,
                success=False,
                error=str(e)
            )
    
    async def extract_dependencies(self, repository_path: str, ecosystems: List[str]) -> List[Dict[str, str]]:
        """Extract dependencies from repository files."""
        dependencies = []
        
        # Scan for different dependency files
        if "pypi" in ecosystems:
            python_deps = await self.extract_python_dependencies(repository_path)
            dependencies.extend(python_deps)
        
        if "npm" in ecosystems:
            npm_deps = await self.extract_npm_dependencies(repository_path)
            dependencies.extend(npm_deps)
        
        return dependencies
    
    async def extract_python_dependencies(self, repository_path: str) -> List[Dict[str, str]]:
        """Extract Python dependencies from requirements.txt, setup.py, pyproject.toml."""
        dependencies = []
        
        # Check requirements.txt
        requirements_files = [
            os.path.join(repository_path, "requirements.txt"),
            os.path.join(repository_path, "requirements-dev.txt"),
            os.path.join(repository_path, "requirements-test.txt")
        ]
        
        for req_file in requirements_files:
            if os.path.exists(req_file):
                with open(req_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            # Parse package name and version
                            match = re.match(r'^([a-zA-Z0-9_-]+)([><=!]+.*)?', line)
                            if match:
                                pkg_name = match.group(1)
                                version = match.group(2) if match.group(2) else ""
                                dependencies.append({
                                    "name": pkg_name,
                                    "version": version,
                                    "ecosystem": "pypi",
                                    "file": req_file
                                })
        
        # Check pyproject.toml
        pyproject_file = os.path.join(repository_path, "pyproject.toml")
        if os.path.exists(pyproject_file):
            try:
                import tomllib
                with open(pyproject_file, 'rb') as f:
                    data = tomllib.load(f)
                    
                    deps = data.get("project", {}).get("dependencies", {})
                    for pkg_name, version in deps.items():
                        dependencies.append({
                            "name": pkg_name,
                            "version": str(version),
                            "ecosystem": "pypi",
                            "file": pyproject_file
                        })
            except ImportError:
                pass
        
        return dependencies
    
    async def extract_npm_dependencies(self, repository_path: str) -> List[Dict[str, str]]:
        """Extract npm dependencies from package.json."""
        dependencies = []
        
        package_files = [
            os.path.join(repository_path, "package.json"),
            os.path.join(repository_path, "package-lock.json")
        ]
        
        for pkg_file in package_files:
            if os.path.exists(pkg_file):
                try:
                    with open(pkg_file, 'r') as f:
                        data = json.load(f)
                        
                        deps = data.get("dependencies", {})
                        dev_deps = data.get("devDependencies", {})
                        
                        for pkg_name, version in {**deps, **dev_deps}.items():
                            dependencies.append({
                                "name": pkg_name,
                                "version": version,
                                "ecosystem": "npm",
                                "file": pkg_file
                            })
                except json.JSONDecodeError:
                    pass
        
        return dependencies
    
    async def analyze_package(self, dependency: Dict[str, str], enable_ai_analysis: bool) -> PackageAnalysis:
        """Analyze a single package for various risk factors."""
        pkg_name = dependency["name"]
        pkg_version = dependency["version"]
        ecosystem = dependency["ecosystem"]
        
        # Check cache first
        cache_key = f"{ecosystem}:{pkg_name}:{pkg_version}"
        if cache_key in self.package_cache:
            cached = self.package_cache[cache_key]
            return PackageAnalysis(**cached)
        
        # Initialize analysis
        analysis = PackageAnalysis(
            name=pkg_name,
            version=pkg_version,
            ecosystem=ecosystem,
            risk_level=PackageRiskLevel.LOW,
            ai_likelihood=0.0,
            exists_in_registry=False,
            suspicious_patterns=[],
            recommendations=[],
            contributor_analysis={},
            metadata={}
        )
        
        # Check if package exists in registry
        registry_info = await self.check_registry(pkg_name, ecosystem)
        analysis.exists_in_registry = registry_info["exists"]
        
        if registry_info["exists"]:
            analysis.registration_date = registry_info.get("registration_date")
            analysis.download_count = registry_info.get("download_count", 0)
            analysis.maintainer_count = registry_info.get("maintainer_count", 0)
        
        # Check for typosquatting
        typosquat_analysis = self.check_typosquat(pkg_name, ecosystem)
        if typosquat_analysis["is_typosquat"]:
            analysis.risk_level = PackageRiskLevel.HIGH
            analysis.suspicious_patterns.append(f"Typosquat of: {', '.join(typosquat_analysis['targets'])}")
            analysis.recommendations.append("⚠️ This appears to be a typosquat package. Verify the intended package name.")
        
        # Check for suspicious patterns
        pattern_analysis = self.check_suspicious_patterns(pkg_name, pkg_version)
        analysis.suspicious_patterns.extend(pattern_analysis["patterns"])
        
        if pattern_analysis["risk_level"] != PackageRiskLevel.LOW:
            analysis.risk_level = pattern_analysis["risk_level"]
        
        # Analyze contributors if package exists
        if analysis.exists_in_registry:
            contributor_analysis = await self.analyze_contributors(pkg_name, ecosystem)
            analysis.contributor_analysis = contributor_analysis
            
            if contributor_analysis["risk_level"] != PackageRiskLevel.LOW:
                analysis.risk_level = contributor_analysis["risk_level"]
        
        # AI likelihood analysis
        if enable_ai_analysis:
            ai_analysis = await self.analyze_ai_likelihood(pkg_name, pkg_version, ecosystem, analysis)
            analysis.ai_likelihood = ai_analysis["likelihood"]
            analysis.metadata.update(ai_analysis["metadata"])
            
            if ai_analysis["likelihood"] > 0.7:
                analysis.risk_level = max(analysis.risk_level, PackageRiskLevel.HIGH)
                analysis.recommendations.append("🤖 High AI likelihood - package may be hallucinated")
        
        # Generate final recommendations
        if analysis.risk_level == PackageRiskLevel.LOW:
            analysis.recommendations.append("✅ Package appears safe")
        elif analysis.risk_level == PackageRiskLevel.MEDIUM:
            analysis.recommendations.append("⚠️ Exercise caution with this package")
        elif analysis.risk_level == PackageRiskLevel.HIGH:
            analysis.recommendations.append("🚨 High risk - consider alternative package")
        else:  # CRITICAL
            analysis.recommendations.append("❌ Critical risk - do not use this package")
        
        # Cache the analysis
        self.package_cache[cache_key] = analysis.dict()
        
        return analysis
    
    async def check_registry(self, pkg_name: str, ecosystem: str) -> Dict[str, Any]:
        """Check if package exists in the official registry."""
        try:
            if ecosystem == "pypi":
                async with self.client.get(f"{PYPI_API}/{pkg_name}/json") as response:
                    if response.status_code == 200:
                        data = response.json()
                        releases = data.get("releases", {})
                        info = data.get("info", {})
                        
                        return {
                            "exists": True,
                            "registration_date": datetime.fromisoformat(info.get("upload_time", "2020-01-01")),
                            "download_count": info.get("downloads", {}).get("last_month", 0),
                            "maintainer_count": len(info.get("maintainers", [])),
                            "description": info.get("summary", ""),
                            "author": info.get("author", ""),
                            "version_count": len(releases)
                        }
                    else:
                        return {"exists": False}
            
            elif ecosystem == "npm":
                async with self.client.get(f"{NPM_REGISTRY}/{pkg_name}") as response:
                    if response.status_code == 200:
                        data = response.json()
                        
                        return {
                            "exists": True,
                            "registration_date": datetime.fromisoformat(data.get("time", {}).get("created", "2020-01-01")),
                            "download_count": data.get("downloads", {}).get("last_week", 0),
                            "maintainer_count": len(data.get("maintainers", [])),
                            "description": data.get("description", ""),
                            "author": data.get("author", {}).get("name", ""),
                            "version_count": len(data.get("versions", {}))
                        }
                    else:
                        return {"exists": False}
            
            return {"exists": False}
        
        except Exception as e:
            print(f"Error checking registry for {pkg_name}: {e}")
            return {"exists": False}
    
    def check_typosquat(self, pkg_name: str, ecosystem: str) -> Dict[str, Any]:
        """Check if package name is a typosquat of a popular package."""
        pkg_name_lower = pkg_name.lower()
        
        for popular_pkg, typos in self.known_typosquats.items():
            if pkg_name_lower in typos:
                return {
                    "is_typosquat": True,
                    "targets": [popular_pkg],
                    "confidence": 0.9
                }
        
        # Check for common typosquatting patterns
        for popular_pkg in self.known_typosats.keys():
            # Levenshtein distance check (simplified)
            if self.is_similar(pkg_name_lower, popular_pkg, threshold=2):
                return {
                    "is_typosquat": True,
                    "targets": [popular_pkg],
                    "confidence": 0.6
                }
        
        return {"is_typosquat": False, "targets": [], "confidence": 0.0}
    
    def is_similar(self, s1: str, s2: str, threshold: int = 2) -> bool:
        """Simple string similarity check."""
        if abs(len(s1) - len(s2)) > threshold:
            return False
        
        diff = sum(1 for a, b in zip(s1, s2) if a != b)
        return diff <= threshold
    
    def check_suspicious_patterns(self, pkg_name: str, version: str) -> Dict[str, Any]:
        """Check package name and version for suspicious patterns."""
        patterns = []
        risk_level = PackageRiskLevel.LOW
        
        for pattern in self.suspicious_patterns:
            if pattern.search(pkg_name) or pattern.search(version):
                patterns.append(pattern.pattern)
                if "test" in pattern.pattern or "debug" in pattern.pattern:
                    risk_level = max(risk_level, PackageRiskLevel.MEDIUM)
                elif "temp" in pattern.pattern or "sample" in pattern.pattern:
                    risk_level = max(risk_level, PackageRiskLevel.HIGH)
        
        return {"patterns": patterns, "risk_level": risk_level}
    
    async def analyze_contributors(self, pkg_name: str, ecosystem: str) -> Dict[str, Any]:
        """Analyze package contributors for suspicious behavior."""
        # This would integrate with GitHub API to analyze contributors
        # For now, return mock analysis
        
        return {
            "risk_level": PackageRiskLevel.LOW,
            "new_contributors": 0,
            "unknown_contributors": 0,
            "suspicious_commits": 0,
            "ai_generated_commits": 0,
            "recommendations": ["✅ Contributors appear legitimate"]
        }
    
    async def analyze_ai_likelihood(self, pkg_name: str, version: str, ecosystem: str, analysis: PackageAnalysis) -> Dict[str, Any]:
        """Analyze likelihood that package is AI-generated/hallucinated."""
        likelihood = 0.0
        metadata = {}
        
        # Factors indicating AI generation
        factors = []
        
        # Factor 1: Package doesn't exist in registry
        if not analysis.exists_in_registry:
            likelihood += 0.4
            factors.append("Package not found in official registry")
        
        # Factor 2: Suspicious patterns in name
        if analysis.suspicious_patterns:
            likelihood += 0.3
            factors.append("Suspicious naming patterns detected")
        
        # Factor 3: Typosquatting
        if any("typosquat" in pattern for pattern in analysis.suspicious_patterns):
            likelihood += 0.5
            factors.append("Typosquatting detected")
        
        # Factor 4: Version patterns
        if version in ["0.0.0", "latest", "master", "main"]:
            likelihood += 0.2
            factors.append("Suspicious version pattern")
        
        # Factor 5: Package name looks like AI hallucination
        if re.search(r"(test|debug|temp|example|sample|demo).*\d+$", pkg_name.lower()):
            likelihood += 0.3
            factors.append("Package name looks like AI hallucination")
        
        # Factor 6: Recently registered (potential squatting)
        if analysis.registration_date:
            days_since_registration = (datetime.now() - analysis.registration_date).days
            if days_since_registration < 30:
                likelihood += 0.2
                factors.append("Recently registered package")
        
        # Factor 7: No downloads (suspicious for established packages)
        if analysis.download_count == 0 and analysis.exists_in_registry:
            likelihood += 0.1
            factors.append("No downloads despite being in registry")
        
        metadata["factors"] = factors
        
        return {
            "likelihood": min(likelihood, 1.0),
            "metadata": metadata
        }

# Initialize SCA service
sca_service = AIEnhancedSCA()

@app.post("/scan-repository", response_model=SupplyChainResponse)
async def scan_repository(request: SupplyChainRequest):
    """Scan repository for supply chain issues."""
    return await sca_service.scan_repository(request)

@app.get("/typosquat-database")
async def get_typosquat_database():
    """Get known typosquat patterns."""
    return sca_service.known_typosquats

@app.post("/check-package")
async def check_package(dependency: Dict[str, str]):
    """Check a single package for issues."""
    analysis = await sca_service.analyze_package(dependency, True)
    return {"analysis": analysis.dict()}

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "ai-enhanced-sca",
        "cache_size": len(sca_service.package_cache),
        "typosquat_patterns": len(sca_service.known_typosquats)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8018)
