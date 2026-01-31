package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/aisec/platform/internal/scanner"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var scanCmd = &cobra.Command{
	Use:   "scan [path]",
	Short: "Scan code for security vulnerabilities",
	Long: `Scan a directory or file for security vulnerabilities using AI analysis.
Supports Python and TypeScript files.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := "."
		if len(args) > 0 {
			path = args[0]
		}

		absPath, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("invalid path: %w", err)
		}

		if _, err := os.Stat(absPath); os.IsNotExist(err) {
			return fmt.Errorf("path does not exist: %s", absPath)
		}

		fmt.Printf("🔍 Scanning %s...\n", absPath)

		config := scanner.ScanConfig{
			Path:      absPath,
			Verbose:   viper.GetBool("verbose"),
			Languages: []string{"python", "typescript"},
		}

		results, err := scanner.Scan(config)
		if err != nil {
			return fmt.Errorf("scan failed: %w", err)
		}

		displayResults(results)
		return nil
	},
}

var (
	outputFormat string
	severity     string
)

func init() {
	scanCmd.Flags().StringVarP(&outputFormat, "output", "o", "table", "Output format (table, json, yaml)")
	scanCmd.Flags().StringVarP(&severity, "severity", "s", "", "Minimum severity (low, medium, high, critical)")
	rootCmd.AddCommand(scanCmd)
}

func displayResults(results scanner.ScanResults) {
	if len(results.Findings) == 0 {
		fmt.Println("✅ No security issues found!")
		return
	}

	fmt.Printf("\n🚨 Found %d security issues:\n\n", len(results.Findings))

	for i, finding := range results.Findings {
		fmt.Printf("%d. [%s] %s\n", i+1, finding.Severity, finding.Title)
		fmt.Printf("   📁 %s:%d\n", finding.File, finding.Line)
		fmt.Printf("   💡 %s\n", finding.Description)

		if finding.Recommendation != "" {
			fmt.Printf("   🔧 Fix: %s\n", finding.Recommendation)
		}

		fmt.Println()
	}

	fmt.Printf("Scan completed in %v\n", results.Duration)
}
