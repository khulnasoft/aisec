package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aisec/platform/pkg/ast"
)

type ScanConfig struct {
	Path       string
	Verbose    bool
	Languages  []string
	Severity   string
	OutputJSON bool
}

type Finding struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Severity       string `json:"severity"`
	File           string `json:"file"`
	Line           int    `json:"line"`
	Recommendation string `json:"recommendation"`
	CWE            string `json:"cwe,omitempty"`
}

type ScanResults struct {
	Findings     []Finding     `json:"findings"`
	Duration     time.Duration `json:"duration"`
	FilesScanned int           `json:"files_scanned"`
}

func Scan(config ScanConfig) (ScanResults, error) {
	start := time.Now()

	results := ScanResults{
		Findings: []Finding{},
	}

	if config.Verbose {
		fmt.Printf("Starting scan in: %s\n", config.Path)
		fmt.Printf("Languages: %v\n", config.Languages)
	}

	// Walk directory and find relevant files
	files, err := findCodeFiles(config.Path, config.Languages)
	if err != nil {
		return results, fmt.Errorf("failed to find code files: %w", err)
	}

	results.FilesScanned = len(files)

	if config.Verbose {
		fmt.Printf("Found %d files to scan\n", len(files))
	}

	// Parse each file and analyze
	for _, file := range files {
		findings, err := scanFile(file, config)
		if err != nil {
			if config.Verbose {
				fmt.Printf("Error scanning %s: %v\n", file, err)
			}
			continue
		}
		results.Findings = append(results.Findings, findings...)
	}

	results.Duration = time.Since(start)

	// Filter by severity if specified
	if config.Severity != "" {
		results.Findings = filterBySeverity(results.Findings, config.Severity)
	}

	return results, nil
}

func findCodeFiles(root string, languages []string) ([]string, error) {
	var files []string

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			// Skip common ignore directories
			if strings.Contains(path, ".git") ||
				strings.Contains(path, "node_modules") ||
				strings.Contains(path, "__pycache__") ||
				strings.Contains(path, ".venv") ||
				strings.Contains(path, "vendor") {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		for _, lang := range languages {
			if (lang == "python" && ext == ".py") ||
				(lang == "typescript" && (ext == ".ts" || ext == ".tsx")) {
				files = append(files, path)
				break
			}
		}

		return nil
	})

	return files, err
}

func scanFile(filePath string, config ScanConfig) ([]Finding, error) {
	var findings []Finding

	ext := strings.ToLower(filepath.Ext(filePath))

	switch ext {
	case ".py":
		return scanPythonFile(filePath, config)
	case ".ts", ".tsx":
		return scanTypeScriptFile(filePath, config)
	default:
		return findings, nil
	}
}

func scanPythonFile(filePath string, config ScanConfig) ([]Finding, error) {
	// Parse Python file using mock tree-sitter
	treeInterface, err := ast.ParsePythonFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Python file: %w", err)
	}

	// Extract context
	context, err := ast.ExtractPythonContext(treeInterface)
	if err != nil {
		return nil, fmt.Errorf("failed to extract context: %w", err)
	}

	// TODO: Send to AI analysis service
	// For now, return mock findings
	findings := []Finding{}

	// Check for common insecure patterns
	for _, fn := range context.Functions {
		if strings.Contains(fn.Name, "delete") || strings.Contains(fn.Name, "remove") {
			if !hasAuthCheck(fn) {
				findings = append(findings, Finding{
					ID:             "idor-001",
					Title:          "Potential IDOR vulnerability",
					Description:    fmt.Sprintf("Function %s performs destructive action without proper authorization check", fn.Name),
					Severity:       "high",
					File:           filePath,
					Line:           fn.Line,
					Recommendation: "Add authorization check to ensure user can only delete their own resources",
					CWE:            "CWE-639",
				})
			}
		}
	}

	return findings, nil
}

func scanTypeScriptFile(filePath string, config ScanConfig) ([]Finding, error) {
	// Similar implementation for TypeScript
	return []Finding{}, nil
}

func hasAuthCheck(fn ast.Function) bool {
	// TODO: Implement proper auth check detection
	// For now, simple heuristic
	return strings.Contains(fn.Body, "authorize") ||
		strings.Contains(fn.Body, "authenticate") ||
		strings.Contains(fn.Body, "current_user")
}

func filterBySeverity(findings []Finding, minSeverity string) []Finding {
	severityOrder := map[string]int{
		"low":      1,
		"medium":   2,
		"high":     3,
		"critical": 4,
	}

	min := severityOrder[minSeverity]
	var filtered []Finding

	for _, finding := range findings {
		if severityOrder[finding.Severity] >= min {
			filtered = append(filtered, finding)
		}
	}

	return filtered
}
