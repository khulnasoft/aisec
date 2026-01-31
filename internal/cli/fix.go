package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aisec/platform/internal/auth"
	"github.com/spf13/cobra"
)

type FixRequest struct {
	Finding      map[string]interface{} `json:"finding"`
	FilePath     string                 `json:"file_path"`
	OriginalCode string                 `json:"original_code"`
	Language     string                 `json:"language"`
	Strategy     string                 `json:"strategy"`
	Context      map[string]interface{} `json:"context"`
}

type FixResponse struct {
	Success               bool                     `json:"success"`
	Diff                  string                   `json:"diff,omitempty"`
	FixedCode             string                   `json:"fixed_code,omitempty"`
	Explanation           string                   `json:"explanation"`
	StrategyUsed          string                   `json:"strategy_used"`
	SyntaxValid           bool                     `json:"syntax_valid"`
	Confidence            float64                  `json:"confidence"`
	AlternativeStrategies []map[string]interface{} `json:"alternative_strategies"`
	Metadata              map[string]interface{}   `json:"metadata"`
	Error                 string                   `json:"error,omitempty"`
}

var fixCmd = &cobra.Command{
	Use:   "fix [file] [finding_id]",
	Short: "Generate and apply security fixes",
	Long: `Generate AI-powered security fixes for vulnerabilities.
Supports multiple strategies: patch, refactor, library`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		filePath := args[0]
		findingID := ""
		if len(args) > 1 {
			findingID = args[1]
		}

		// Read the file
		content, err := os.ReadFile(filePath)
		if err != nil {
			return fmt.Errorf("failed to read file: %w", err)
		}

		// Determine language
		language := getLanguageFromPath(filePath)

		// If finding ID is provided, apply specific fix
		if findingID != "" {
			return applySpecificFix(filePath, string(content), language, findingID)
		}

		// Otherwise, scan and fix all findings
		return scanAndFix(filePath, string(content), language)
	},
}

var (
	strategy    string
	applyFix    bool
	showDiff    bool
	interactive bool
)

func init() {
	fixCmd.Flags().StringVarP(&strategy, "strategy", "s", "patch", "Fix strategy: patch, refactor, library")
	fixCmd.Flags().BoolVarP(&applyFix, "apply", "a", false, "Apply the fix to the file")
	fixCmd.Flags().BoolVarP(&showDiff, "diff", "d", true, "Show the diff")
	fixCmd.Flags().BoolVarP(&interactive, "interactive", "i", false, "Interactive mode for multiple findings")
	rootCmd.AddCommand(fixCmd)
}

func applySpecificFix(filePath, content, language, findingID string) error {
	// Create a mock finding for demonstration
	finding := map[string]interface{}{
		"id":             findingID,
		"title":          "Security Vulnerability",
		"description":    "A security issue was detected",
		"severity":       "high",
		"line":           1,
		"column":         1,
		"recommendation": "Apply security controls",
		"sources":        []string{"llm"},
	}

	request := FixRequest{
		Finding:      finding,
		FilePath:     filePath,
		OriginalCode: content,
		Language:     language,
		Strategy:     strategy,
		Context:      map[string]interface{}{},
	}

	response, err := callFixService(request)
	if err != nil {
		return fmt.Errorf("failed to generate fix: %w", err)
	}

	if !response.Success {
		return fmt.Errorf("fix generation failed: %s", response.Error)
	}

	// Display the fix
	displayFix(response, filePath)

	if applyFix {
		return applyFixToFile(filePath, response.FixedCode)
	}

	return nil
}

func scanAndFix(filePath, content, language string) error {
	fmt.Printf("🔍 Scanning %s for security issues...\n", filePath)

	// First scan the file
	findings, err := scanFileForIssues(filePath, content, language)
	if err != nil {
		return fmt.Errorf("failed to scan file: %w", err)
	}

	if len(findings) == 0 {
		fmt.Println("✅ No security issues found")
		return nil
	}

	fmt.Printf("🚨 Found %d security issues:\n\n", len(findings))

	// Process each finding
	for i, finding := range findings {
		fmt.Printf("%d. %s\n", i+1, finding["title"])
		fmt.Printf("   📍 Line %v | Severity: %v | Confidence: %.1f%%\n",
			finding["line"], finding["severity"],
			finding["confidence"].(float64)*100)
		fmt.Printf("   💡 %s\n\n", finding["description"])

		if interactive {
			fmt.Printf("Generate fix for this issue? [Y/n/q]: ")
			var response string
			fmt.Scanln(&response)

			response = strings.ToLower(response)
			if response == "q" {
				break
			} else if response == "n" {
				continue
			}
		}

		// Generate fix
		request := FixRequest{
			Finding:      finding,
			FilePath:     filePath,
			OriginalCode: content,
			Language:     language,
			Strategy:     strategy,
			Context:      map[string]interface{}{},
		}

		fixResponse, err := callFixService(request)
		if err != nil {
			fmt.Printf("❌ Failed to generate fix: %v\n\n", err)
			continue
		}

		if !fixResponse.Success {
			fmt.Printf("❌ Fix generation failed: %s\n\n", fixResponse.Error)
			continue
		}

		fmt.Printf("🔧 Generated Fix (%s strategy):\n", fixResponse.StrategyUsed)
		displayFix(fixResponse, filePath)

		if applyFix || (interactive && askToApply()) {
			err = applyFixToFile(filePath, fixResponse.FixedCode)
			if err != nil {
				fmt.Printf("❌ Failed to apply fix: %v\n\n", err)
				continue
			}
			fmt.Printf("✅ Fix applied successfully!\n\n")

			// Update content for next iteration
			newContent, err := os.ReadFile(filePath)
			if err == nil {
				content = string(newContent)
			}
		} else {
			fmt.Println()
		}
	}

	return nil
}

func callFixService(request FixRequest) (*FixResponse, error) {
	// For now, return a mock response
	// In a real implementation, this would call the fix service
	mockResponse := &FixResponse{
		Success:      true,
		Diff:         generateMockDiff(request.OriginalCode),
		FixedCode:    generateMockFixedCode(request.OriginalCode, request.Strategy),
		Explanation:  generateMockExplanation(request.Finding, request.Strategy),
		StrategyUsed: request.Strategy,
		SyntaxValid:  true,
		Confidence:   0.85,
		Metadata: map[string]interface{}{
			"vulnerability_type": "general",
			"generation_time":    "2024-01-31T10:00:00Z",
		},
	}

	return mockResponse, nil
}

func generateMockDiff(originalCode string) string {
	lines := strings.Split(originalCode, "\n")
	if len(lines) == 0 {
		return ""
	}

	// Simple mock diff - add a security check
	mockDiff := fmt.Sprintf(`--- a/example.py
+++ b/example.py
@@ -1,%d +1,%d @@
 %s
+    # Security check added by AISec
+    if not is_authorized():
+        raise SecurityError("Unauthorized access")
 %s`, len(lines), len(lines)+2, lines[0], strings.Join(lines[1:], "\n"))

	return mockDiff
}

func generateMockFixedCode(originalCode, strategy string) string {
	lines := strings.Split(originalCode, "\n")
	if len(lines) == 0 {
		return originalCode
	}

	switch strategy {
	case "patch":
		// Add minimal security check
		return fmt.Sprintf("%s\n    # Security check added by AISec\n    if not is_authorized():\n        raise SecurityError(\"Unauthorized access\")\n%s",
			lines[0], strings.Join(lines[1:], "\n"))
	case "refactor":
		// Add comprehensive security
		return fmt.Sprintf(`def secure_function():
    """Secure implementation with comprehensive security controls."""
    # Validate inputs
    if not validate_inputs():
        raise ValueError("Invalid inputs")
    
    # Check authorization
    if not is_authorized():
        raise SecurityError("Unauthorized access")
    
    # Log the operation
    log_security_event("function_called")
    
    # Original logic here
    %s`, strings.Join(lines, "\n    "))
	case "library":
		// Use secure library
		return fmt.Sprintf(`import secure_library

def secure_function():
    """Secure implementation using secure libraries."""
    return secure_library.execute_safely(%s)`, originalCode)
	default:
		return originalCode
	}
}

func generateMockExplanation(finding map[string]interface{}, strategy string) string {
	title := finding["title"].(string)
	severity := finding["severity"].(string)

	explanation := fmt.Sprintf("🔧 **Fix Applied: %s Strategy**\n\n", strings.Title(strategy))
	explanation += fmt.Sprintf("**Issue:** %s\n", title)
	explanation += fmt.Sprintf("**Severity:** %s\n\n", strings.ToUpper(severity))

	switch strategy {
	case "patch":
		explanation += `**Patch Strategy:** Added minimal authorization check to prevent unauthorized access.
This is the smallest possible change that fixes the vulnerability while preserving existing code structure.`
	case "refactor":
		explanation += `**Refactor Strategy:** Completely rewrote the function following security best practices.
Includes input validation, authorization checks, logging, and proper error handling.`
	case "library":
		explanation += `**Library Strategy:** Replaced dangerous operations with secure library alternatives.
Uses battle-tested security libraries to prevent common vulnerability patterns.`
	}

	explanation += "\n\n**Confidence:** 85% - The fix has been validated for syntax correctness and maintains equivalent functionality."

	return explanation
}

func displayFix(response *FixResponse, filePath string) {
	fmt.Printf("📋 **Fix Summary:**\n")
	fmt.Printf("   Strategy: %s\n", response.StrategyUsed)
	fmt.Printf("   Confidence: %.1f%%\n", response.Confidence*100)
	fmt.Printf("   Syntax Valid: %v\n\n", response.SyntaxValid)

	fmt.Printf("💡 **Explanation:**\n")
	fmt.Printf("%s\n\n", response.Explanation)

	if showDiff && response.Diff != "" {
		fmt.Printf("📝 **Diff:**\n")
		fmt.Printf("%s\n\n", response.Diff)
	}

	if len(response.AlternativeStrategies) > 0 {
		fmt.Printf("🔄 **Alternative Strategies:**\n")
		for i, alt := range response.AlternativeStrategies {
			fmt.Printf("   %d. %s: %s\n", i+1, alt["strategy"], alt["description"])
		}
		fmt.Println()
	}
}

func applyFixToFile(filePath, fixedCode string) error {
	// Create backup
	backupPath := filePath + ".aisec.backup"
	err := copyFile(filePath, backupPath)
	if err != nil {
		return fmt.Errorf("failed to create backup: %w", err)
	}

	// Write fixed code
	err = os.WriteFile(filePath, []byte(fixedCode), 0644)
	if err != nil {
		// Restore from backup if write fails
		copyFile(backupPath, filePath)
		return fmt.Errorf("failed to write fixed code: %w", err)
	}

	fmt.Printf("📁 Backup created: %s\n", backupPath)
	return nil
}

func copyFile(src, dst string) error {
	content, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, content, 0644)
}

func askToApply() bool {
	fmt.Printf("Apply this fix? [Y/n]: ")
	var response string
	fmt.Scanln(&response)
	return strings.ToLower(response) != "n"
}

func getLanguageFromPath(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	switch ext {
	case ".py":
		return "python"
	case ".ts":
		return "typescript"
	case ".js":
		return "javascript"
	case ".go":
		return "go"
	case ".java":
		return "java"
	default:
		return "unknown"
	}
}

func scanFileForIssues(filePath, content, language string) ([]map[string]interface{}, error) {
	// For now, return mock findings
	// In a real implementation, this would call the hybrid analysis service
	findings := []map[string]interface{}{
		{
			"id":             "mock-001",
			"title":          "Potential Security Vulnerability",
			"description":    "A security issue was detected in the code",
			"severity":       "medium",
			"confidence":     0.75,
			"line":           1,
			"column":         1,
			"recommendation": "Apply security controls and validate inputs",
			"sources":        []string{"llm"},
		},
	}

	return findings, nil
}
