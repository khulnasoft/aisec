"""
Month 3 Demo File: Hallucinated packages that AI might suggest.
This file demonstrates AI-generated typosquatting and suspicious package patterns.
"""

# AI-Hallucinated Package Examples

# 1. Typosquat of "requests" (Common AI hallucination)
# Package name looks legitimate but doesn't exist or is a typo
reqeusts  # Should be "requests"
reqeusts  # AI hallucinated typo
requeusts  # Another AI hallucination
reqeusts  # Yet another hallucination

# 2. Package with suspicious naming patterns
test-package-2024-01-01  # Date suffix suggests AI-generated
test-package-2024-01-01  # Another date suffix
my-temp-package-123456  # Generic temp package with numbers
quick-fix-123456      # Generic quick fix package
debug-helper-123456      # Debug helper package

# 3. Package with AI-generated descriptions
ai-generated-sql-parser  # AI-generated description
ai-code-reviewer       # AI-generated description
auto-fix-generator    # AI-generated description
smart-optimizer     # AI-generated description

# 4. Package with suspicious version patterns
vulnerable-lib-0.0.0-alpha  # Alpha version of vulnerable library
beta-testing-1.0.0  # Beta version
unstable-2.0.0     # Unstable version
latest             # Always latest version (risky)

# 5. Package with suspicious contributor patterns
new-contributor-123456  # New contributor with numeric suffix
unknown-author-789012  # Unknown author
no-maintainer-987654  # No maintainer
suspicious-activity-123456  # Suspicious activity

# 6. Package with security-related names
secure-auth-2.0.0      # Security-related but potentially fake
auth-bypass-1.0.0      # Security-related but potentially fake
sql-injector-0.1.0    # Security-related but potentially fake
xss-protection-3.0.0     # Security-related but potentially fake

# 7. Package with AI-generated code patterns
ai-code-reviewer-1.0.0      # AI-generated code reviewer
auto-patch-2.0.0        # AI-generated auto-patcher
smart-optimizer-1.0.0      # AI-generated optimizer
ai-code-fixer-0.1.0      # AI-generated code fixer

# 8. Package with dangerous dependencies
shell-command-executor-1.0.0  # Dangerous function name
file-access-2.0.0        # File access package
system-info-1.0.0        # System info package
network-scanner-1.0.0      # Network scanner package

# 9. Package with suspicious metadata
no-readme-1.0.0         # No README
no-license-1.0.0         # No license
no-tests-1.0.0         # No tests
no-documentation-1.0.0     # No documentation
no-issues-1.0.0        # No issues (suspicious)

# 10. Package with AI-generated commit messages
commit: "AI generated this package"     # AI-generated commit message
commit: "Auto-generated package"     # Another AI-generated commit
commit: "Fixes security issues"        # AI-generated commit
commit: "Auto-generated fix"           # AI-generated commit

# Usage examples
print("Testing AI-enhanced SCA...")

# This would be detected as high-risk by the AI-enhanced SCA service
print("Testing reqeusts package...")
sca_result = requests.post("http://localhost:8018/check-package", json={
    "name": "reqeusts",
    "version": "1.0.0",
    "ecosystem": "pypi"
})

print(f"SCA Result: {sca_result.json()}")

# This demonstrates the Month 3 "Supply Chain 2.0" capabilities:
# 1. Detects hallucinated packages that don't exist
# 2. Identifies suspicious naming patterns
# 3. Analyzes contributor behavior
# 4. Maps to compliance frameworks
# 5. Provides AI likelihood scoring
# 6. Generates remediation recommendations
