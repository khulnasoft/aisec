package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/aisec/platform/internal/auth"
)

type ExplainRequest struct {
	FindingID    string            `json:"finding_id"`
	Title        string            `json:"title"`
	Description  string            `json:"description"`
	FilePath     string            `json:"file_path"`
	Line         int               `json:"line"`
	Severity     string            `json:"severity"`
	RiskScore    float64           `json:"risk_score"`
	Sources      []string          `json:"sources"`
	Recommendation string          `json:"recommendation"`
	Context      map[string]interface{} `json:"context"`
}

type ExplainResponse struct {
	Explanation string `json:"explanation"`
	TeacherMode  bool   `json:"teacher_mode"`
	Examples     []string `json:"examples"`
	FixSteps     []string `json:"fix_steps"`
	RelatedConcepts []string `json:"related_concepts"`
	Success      bool   `json:"success"`
	Error        string  `json:"error,omitempty"`
}

var explainCmd = &cobra.Command{
	Use:   "explain <finding_id>",
	Short: "Get detailed explanation for a security finding",
	Long: `Get an interactive, teacher-mode explanation for a security finding.
This helps developers understand why something is a vulnerability and how to fix it.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		findingID := args[0]
		
		// For now, create a mock finding based on the ID
		// In a real implementation, this would fetch from a database or API
		finding := createMockFinding(findingID)
		
		// Get explanation from the AI service
		explanation, err := getExplanation(finding)
		if err != nil {
			return fmt.Errorf("failed to get explanation: %w", err)
		}
		
		// Display the explanation
		displayExplanation(finding, explanation)
		
		return nil
	},
}

var (
	teacherMode bool
	verbose     bool
)

func init() {
	explainCmd.Flags().BoolVarP(&teacherMode, "teacher", "t", true, "Enable teacher mode explanations")
	explainCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show verbose output")
	rootCmd.AddCommand(explainCmd)
}

func createMockFinding(findingID string) ExplainRequest {
	// Create mock findings based on ID patterns
	if strings.Contains(findingID, "idor") {
		return ExplainRequest{
			FindingID:    findingID,
			Title:        "Insecure Direct Object Reference (IDOR)",
			Description:  "Function allows access to resources without proper authorization check",
			FilePath:     "examples/cross_file_vulnerability.py",
			Line:         8,
			Severity:     "high",
			RiskScore:    85.0,
			Sources:      ["semgrep", "llm", "reachability"],
			Recommendation: "Add authorization check to ensure users can only access their own resources",
			Context: map[string]interface{}{
				"function_name": "delete_user_endpoint",
				"api_route":    "/delete_user/{user_id}",
				"data_access":  "database",
			},
		}
	} else if strings.Contains(findingID, "sql") {
		return ExplainRequest{
			FindingID:    findingID,
			Title:        "SQL Injection Vulnerability",
			Description:  "User input directly concatenated into SQL query without proper sanitization",
			FilePath:     "examples/vulnerable_code.py",
			Line:         25,
			Severity:     "critical",
			RiskScore:    95.0,
			Sources:      ["semgrep", "llm"],
			Recommendation: "Use parameterized queries or ORM methods instead of string concatenation",
			Context: map[string]interface{}{
				"function_name": "search_users",
				"api_route":    "/search",
				"injection_type": "sql",
			},
		}
	} else {
		return ExplainRequest{
			FindingID:    findingID,
			Title:        "Security Vulnerability",
			Description:  "A security issue was detected in the code",
			FilePath:     "examples/vulnerable_code.py",
			Line:         1,
			Severity:     "medium",
			RiskScore:    50.0,
			Sources:      ["llm"],
			Recommendation: "Review the code and implement proper security controls",
			Context:      map[string]interface{}{},
		}
	}
}

func getExplanation(finding ExplainRequest) (ExplainResponse, error) {
	// For now, generate a mock explanation
	// In a real implementation, this would call the LLM service
	explanation := ExplainResponse{
		Explanation: generateExplanation(finding),
		TeacherMode:  teacherMode,
		Examples:     generateExamples(finding),
		FixSteps:     generateFixSteps(finding),
		RelatedConcepts: generateRelatedConcepts(finding),
		Success:      true,
	}
	
	return explanation, nil
}

func generateExplanation(finding ExplainRequest) string {
	if finding.Title == "Insecure Direct Object Reference (IDOR)" {
		return `🎯 **Understanding IDOR Vulnerabilities**

**What is IDOR?**
IDOR (Insecure Direct Object Reference) is a security vulnerability where an application uses user-supplied input to access objects directly, without verifying that the user is authorized to access those specific objects.

**Why This is Dangerous:**
In your code, the `delete_user_endpoint` function takes a `user_id` from the URL and directly calls `database_utils.delete_user_record(user_id)`. This means:

1. **Any authenticated user** can delete **any user's account** by simply changing the user_id in the URL
2. **No authorization check** ensures the current user owns the account being deleted
3. **Business impact**: Data loss, account takeover, compliance violations

**Real-World Impact:**
- An attacker could delete the admin account
- A user could delete another user's data
- This could lead to GDPR violations and fines

**The Fix:**
Always verify that the current user has permission to perform the action on the target resource.`
	} else if finding.Title == "SQL Injection Vulnerability" {
		return `🔍 **Understanding SQL Injection**

**What is SQL Injection?**
SQL Injection occurs when user input is directly inserted into SQL queries without proper sanitization, allowing attackers to manipulate the query structure.

**Why This is Critical:**
Your code constructs SQL queries like this:
\`\`\`python
query = f"SELECT * FROM users WHERE name LIKE '%{q}%'"
\`\`\`

An attacker could input: `admin'; DROP TABLE users; --`
This would become: `SELECT * FROM users WHERE name LIKE '%admin'; DROP TABLE users; --%'`

**Potential Damage:**
- Complete database deletion
- Data exfiltration
- Authentication bypass
- Remote code execution

**The Fix:**
Use parameterized queries (prepared statements) that separate SQL logic from data.`
	}
	
	return fmt.Sprintf(`🔍 **Security Finding: %s**

**Description:**
%s

**Risk Level: %s (%.1f/100)**

**Why This Matters:**
This vulnerability could allow attackers to compromise your application's security. The specific risks depend on how this code is used in your application.

**Recommendation:**
%s

**Next Steps:**
Review the code and implement the recommended security controls to mitigate this vulnerability.`,
		finding.Title, finding.Description, finding.Severity, finding.RiskScore, finding.Recommendation)
}

func generateExamples(finding ExplainRequest) []string {
	if finding.Title == "Insecure Direct Object Reference (IDOR)" {
		return []string{
			"❌ Vulnerable: DELETE /api/users/123 (any user can delete any user)",
			"✅ Secure: DELETE /api/users/123 (only user 123 or admin can delete)",
			"❌ Attack: curl -X DELETE 'http://app.com/api/users/1' -H 'Auth: user2_token'",
			"✅ Defense: Verify current_user.id == requested_user.id OR current_user.is_admin",
		}
	} else if finding.Title == "SQL Injection Vulnerability" {
		return []string{
			"❌ Vulnerable: query = f'SELECT * FROM users WHERE name LIKE \\'%{user_input}%\\''",
			"✅ Secure: query = 'SELECT * FROM users WHERE name LIKE %s'; cursor.execute(query, (f'%{user_input}%',))",
			"❌ Attack: Input: admin'; DROP TABLE users; --",
			"✅ Defense: Use parameterized queries or ORM methods",
		}
	}
	
	return []string{
		"Review the specific code context to understand the vulnerability",
		"Implement the recommended security controls",
		"Test the fix to ensure it resolves the vulnerability",
	}
}

func generateFixSteps(finding ExplainRequest) []string {
	if finding.Title == "Insecure Direct Object Reference (IDOR)" {
		return []string{
			"1. Add user authentication check",
			"2. Verify user authorization for the target resource",
			"3. Implement proper error handling",
			"4. Add logging for security monitoring",
			"Example fix:\n```python\n@app.delete('/users/{user_id}')\ndef delete_user(user_id: int, current_user: User = Depends(get_current_user)):\n    # Check if user can delete this account\n    if current_user.id != user_id and not current_user.is_admin:\n        raise HTTPException(403, 'Not authorized')\n    \n    return database_utils.delete_user_record(user_id)\n```",
		}
	} else if finding.Title == "SQL Injection Vulnerability" {
		return []string{
			"1. Replace string concatenation with parameterized queries",
			"2. Use prepared statements or ORM methods",
			"3. Validate and sanitize all user input",
			"4. Implement proper error handling",
			"Example fix:\n```python\n# Instead of:\nquery = f'SELECT * FROM users WHERE name LIKE \\'%{q}%\\''\n\n# Use:\nquery = 'SELECT * FROM users WHERE name LIKE %s'\ncursor.execute(query, (f'%{q}%',))\n```",
		}
	}
	
	return []string{
		"1. Review the security issue in context",
		"2. Implement the recommended fix",
		"3. Test the solution thoroughly",
		"4. Add security tests to prevent regression",
	}
}

func generateRelatedConcepts(finding ExplainRequest) []string {
	if finding.Title == "Insecure Direct Object Reference (IDOR)" {
		return []string{
			"Authorization vs Authentication",
			"Access Control Patterns",
			"OWASP Top 10 - A01 Broken Access Control",
			"Resource Ownership Verification",
			"Privilege Escalation Prevention",
		}
	} else if finding.Title == "SQL Injection Vulnerability" {
		return []string{
			"OWASP Top 10 - A03 Injection",
			"Parameterized Queries",
			"Prepared Statements",
			"Input Validation and Sanitization",
			"ORM Security Best Practices",
		}
	}
	
	return []string{
		"Secure Coding Practices",
		"Input Validation",
		"Authentication and Authorization",
		"Error Handling",
		"Security Testing",
	}
}

func displayExplanation(finding ExplainRequest, explanation ExplainResponse) {
	fmt.Printf("\n🔍 **Security Finding Explanation**\n")
	fmt.Printf("═══════════════════════════════════════\n\n")
	
	fmt.Printf("📋 **Finding Details:**\n")
	fmt.Printf("   ID: %s\n", finding.FindingID)
	fmt.Printf("   Title: %s\n", finding.Title)
	fmt.Printf("   File: %s:%d\n", finding.FilePath, finding.Line)
	fmt.Printf("   Severity: %s (%.1f/100)\n", finding.Severity, finding.RiskScore)
	fmt.Printf("   Sources: %s\n", strings.Join(finding.Sources, ", "))
	
	fmt.Printf("\n🎯 **Explanation:**\n")
	fmt.Printf("%s\n\n", explanation.Explanation)
	
	if explanation.TeacherMode && len(explanation.Examples) > 0 {
		fmt.Printf("💡 **Examples:**\n")
		for i, example := range explanation.Examples {
			fmt.Printf("   %d. %s\n", i+1, example)
		}
		fmt.Printf("\n")
	}
	
	if len(explanation.FixSteps) > 0 {
		fmt.Printf("🔧 **Fix Steps:**\n")
		for i, step := range explanation.FixSteps {
			fmt.Printf("   %d. %s\n", i+1, step)
		}
		fmt.Printf("\n")
	}
	
	if explanation.TeacherMode && len(explanation.RelatedConcepts) > 0 {
		fmt.Printf("📚 **Related Concepts:**\n")
		for i, concept := range explanation.RelatedConcepts {
			fmt.Printf("   • %s\n", concept)
		}
		fmt.Printf("\n")
	}
	
	if verbose {
		fmt.Printf("🔍 **Verbose Context:**\n")
		contextJSON, _ := json.MarshalIndent(finding.Context, "   ", "  ")
		fmt.Printf("   %s\n\n", string(contextJSON))
	}
	
	fmt.Printf("💬 **Need more help?**\n")
	fmt.Printf("   • Run 'aisec scan --verbose' for detailed analysis\n")
	fmt.Printf("   • Check the documentation for best practices\n")
	fmt.Printf("   • Contact your security team for guidance\n\n")
}
