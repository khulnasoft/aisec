package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// Rule represents a security rule in the registry
type Rule struct {
	ID          string            `yaml:"id" json:"id"`
	Name        string            `yaml:"name" json:"name"`
	Description string            `yaml:"description" json:"description"`
	Author      string            `yaml:"author" json:"author"`
	Version     string            `yaml:"version" json:"version"`
	Category    string            `yaml:"category" json:"category"`
	Severity    string            `yaml:"severity" json:"severity"`
	Language    string            `yaml:"language" json:"language"`
	Tags        []string          `yaml:"tags" json:"tags"`
	Conditions  string            `yaml:"conditions" json:"conditions"`
	Actions     string            `yaml:"actions" json:"actions"`
	Metadata    map[string]string `yaml:"metadata" json:"metadata"`
	CreatedAt   time.Time         `yaml:"created_at" json:"created_at"`
	UpdatedAt   time.Time         `yaml:"updated_at" json:"updated_at"`
}

// HallOfFameEntry represents a contributor in the Security Hall of Fame
type HallOfFameEntry struct {
	Author      string    `yaml:"author" json:"author"`
	TotalRules  int       `yaml:"total_rules" json:"total_rules"`
	UsageCount  int       `yaml:"usage_count" json:"usage_count"`
	Category    string    `yaml:"category" json:"category"`
	JoinedAt    time.Time `yaml:"joined_at" json:"joined_at"`
	LastActive  time.Time `yaml:"last_active" json:"last_active"`
	Awards      []string  `yaml:"awards" json:"awards"`
}

// RegistryResponse represents the response from the registry API
type RegistryResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

var registryCmd = &cobra.Command{
	Use:   "registry",
	Short: "Manage security rule registry",
	Long: `The AISec Rule Registry allows you to publish, discover, and share
security rules for AI-generated code vulnerability detection.`,
}

var publishCmd = &cobra.Command{
	Use:   "publish <rule-file>",
	Short: "Publish a security rule to the registry",
	Long: `Publish a custom security rule to the AISec Registry.
Rules are validated and made available to the community.

Example:
  aisec registry publish my-custom-rule.yaml
  aisec registry publish ./rules/sql-injection.yaml`,
	Args: cobra.ExactArgs(1),
	RunE: runPublish,
}

var listCmd = &cobra.Command{
	Use:   "list [category]",
	Short: "List available rules in the registry",
	Long: `List security rules from the AISec Registry.
Optionally filter by category (e.g., injection, authentication, authorization).`,
	Args: cobra.MaximumNArgs(1),
	RunE: runList,
}

var searchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Search for rules in the registry",
	Long: `Search for security rules by name, description, or tags.
Supports keyword matching and tag filtering.

Example:
  aisec registry search "sql injection"
  aisec registry search "python" --tags authentication`,
	Args: cobra.ExactArgs(1),
	RunE: runSearch,
}

var hallOfFameCmd = &cobra.Command{
	Use:   "halloffame",
	Short: "Show Security Hall of Fame",
	Long: `Display the Security Hall of Fame featuring top contributors
who have created the most used and impactful security rules.`,
	RunE: runHallOfFame,
}

func init() {
	registryCmd.AddCommand(publishCmd)
	registryCmd.AddCommand(listCmd)
	registryCmd.AddCommand(searchCmd)
	registryCmd.AddCommand(hallOfFameCmd)

	// Add flags for search command
	searchCmd.Flags().StringSliceVarP(&searchTags, "tags", "t", []string{}, "Filter by tags")
	searchCmd.Flags().StringVarP(&searchLanguage, "language", "l", "", "Filter by programming language")
	searchCmd.Flags().StringVarP(&searchSeverity, "severity", "s", "", "Filter by severity level")

	rootCmd.AddCommand(registryCmd)
}

var (
	searchTags     []string
	searchLanguage string
	searchSeverity string
)

func runPublish(cmd *cobra.Command, args []string) error {
	ruleFile := args[0]
	
	// Validate rule file exists
	if _, err := os.Stat(ruleFile); os.IsNotExist(err) {
		return fmt.Errorf("rule file does not exist: %s", ruleFile)
	}

	// Read and parse rule file
	rule, err := loadRuleFromFile(ruleFile)
	if err != nil {
		return fmt.Errorf("failed to load rule: %w", err)
	}

	// Validate rule structure
	if err := validateRule(rule); err != nil {
		return fmt.Errorf("rule validation failed: %w", err)
	}

	// Set timestamps
	now := time.Now()
	rule.CreatedAt = now
	rule.UpdatedAt = now

	// Get registry URL from config
	registryURL := viper.GetString("registry.url")
	if registryURL == "" {
		registryURL = "https://registry.aisec.dev/api/v1"
	}

	// Publish rule to registry
	if err := publishRuleToRegistry(registryURL, rule); err != nil {
		return fmt.Errorf("failed to publish rule: %w", err)
	}

	fmt.Printf("✅ Successfully published rule '%s' to AISec Registry\n", rule.Name)
	fmt.Printf("🔗 Rule ID: %s\n", rule.ID)
	fmt.Printf("📊 View at: %s/rules/%s\n", registryURL, rule.ID)
	
	return nil
}

func runList(cmd *cobra.Command, args []string) error {
	category := ""
	if len(args) > 0 {
		category = args[0]
	}

	registryURL := viper.GetString("registry.url")
	if registryURL == "" {
		registryURL = "https://registry.aisec.dev/api/v1"
	}

	rules, err := listRulesFromRegistry(registryURL, category)
	if err != nil {
		return fmt.Errorf("failed to list rules: %w", err)
	}

	if len(rules) == 0 {
		fmt.Println("No rules found.")
		return nil
	}

	fmt.Printf("📋 Found %d rules:\n\n", len(rules))
	for _, rule := range rules {
		fmt.Printf("🔹 %s (%s)\n", rule.Name, rule.ID)
		fmt.Printf("   Description: %s\n", rule.Description)
		fmt.Printf("   Author: %s | Language: %s | Severity: %s\n", 
			rule.Author, rule.Language, rule.Severity)
		fmt.Printf("   Tags: %v\n\n", rule.Tags)
	}

	return nil
}

func runSearch(cmd *cobra.Command, args []string) error {
	query := args[0]

	registryURL := viper.GetString("registry.url")
	if registryURL == "" {
		registryURL = "https://registry.aisec.dev/api/v1"
	}

	searchParams := map[string]string{
		"q": query,
	}
	
	if len(searchTags) > 0 {
		searchParams["tags"] = fmt.Sprintf("%v", searchTags)
	}
	if searchLanguage != "" {
		searchParams["language"] = searchLanguage
	}
	if searchSeverity != "" {
		searchParams["severity"] = searchSeverity
	}

	rules, err := searchRulesInRegistry(registryURL, searchParams)
	if err != nil {
		return fmt.Errorf("failed to search rules: %w", err)
	}

	if len(rules) == 0 {
		fmt.Printf("No rules found for query: %s\n", query)
		return nil
	}

	fmt.Printf("🔍 Search results for '%s':\n\n", query)
	for _, rule := range rules {
		fmt.Printf("🎯 %s (%s)\n", rule.Name, rule.ID)
		fmt.Printf("   Description: %s\n", rule.Description)
		fmt.Printf("   Author: %s | Language: %s | Severity: %s\n", 
			rule.Author, rule.Language, rule.Severity)
		fmt.Printf("   Tags: %v\n\n", rule.Tags)
	}

	return nil
}

func runHallOfFame(cmd *cobra.Command, args []string) error {
	registryURL := viper.GetString("registry.url")
	if registryURL == "" {
		registryURL = "https://registry.aisec.dev/api/v1"
	}

	entries, err := getHallOfFameFromRegistry(registryURL)
	if err != nil {
		return fmt.Errorf("failed to get hall of fame: %w", err)
	}

	if len(entries) == 0 {
		fmt.Println("No hall of fame entries found.")
		return nil
	}

	fmt.Println("🏆 Security Hall of Fame")
	fmt.Println("========================")
	fmt.Println("Top contributors to AISec Registry:\n")

	for i, entry := range entries {
		fmt.Printf("#%d %s\n", i+1, entry.Author)
		fmt.Printf("   📊 Rules: %d | Usage: %d\n", entry.TotalRules, entry.UsageCount)
		fmt.Printf("   🏅 Awards: %v\n", entry.Awards)
		fmt.Printf("   📅 Joined: %s | Last Active: %s\n\n", 
			entry.JoinedAt.Format("2006-01-02"), 
			entry.LastActive.Format("2006-01-02"))
	}

	return nil
}

func loadRuleFromFile(filename string) (*Rule, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var rule Rule
	if err := yaml.Unmarshal(data, &rule); err != nil {
		return nil, err
	}

	// Set ID from filename if not present
	if rule.ID == "" {
		rule.ID = filepath.Base(filename[:len(filename)-len(filepath.Ext(filename))])
	}

	return &rule, nil
}

func validateRule(rule *Rule) error {
	if rule.Name == "" {
		return fmt.Errorf("rule name is required")
	}
	if rule.Description == "" {
		return fmt.Errorf("rule description is required")
	}
	if rule.Author == "" {
		return fmt.Errorf("rule author is required")
	}
	if rule.Conditions == "" {
		return fmt.Errorf("rule conditions are required")
	}
	if rule.Actions == "" {
		return fmt.Errorf("rule actions are required")
	}
	if rule.Language == "" {
		return fmt.Errorf("rule language is required")
	}
	if rule.Severity == "" {
		return fmt.Errorf("rule severity is required")
	}

	// Validate severity level
	validSeverities := []string{"low", "medium", "high", "critical"}
	severityValid := false
	for _, s := range validSeverities {
		if rule.Severity == s {
			severityValid = true
			break
		}
	}
	if !severityValid {
		return fmt.Errorf("invalid severity level: %s (must be one of: %v)", rule.Severity, validSeverities)
	}

	return nil
}

func publishRuleToRegistry(registryURL string, rule *Rule) error {
	jsonData, err := json.Marshal(rule)
	if err != nil {
		return err
	}

	resp, err := http.Post(
		registryURL+"/rules",
		"application/json",
		bytes.NewBuffer(jsonData),
	)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("registry returned status %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

func listRulesFromRegistry(registryURL, category string) ([]*Rule, error) {
	url := registryURL + "/rules"
	if category != "" {
		url += "?category=" + category
	}

	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned status %d", resp.StatusCode)
	}

	var response struct {
		Success bool   `json:"success"`
		Rules   []*Rule `json:"rules"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return nil, err
	}

	return response.Rules, nil
}

func searchRulesInRegistry(registryURL string, params map[string]string) ([]*Rule, error) {
	url := registryURL + "/rules/search"
	
	// Add query parameters
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	q := req.URL.Query()
	for key, value := range params {
		q.Add(key, value)
	}
	req.URL.RawQuery = q.Encode()

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned status %d", resp.StatusCode)
	}

	var response struct {
		Success bool   `json:"success"`
		Rules   []*Rule `json:"rules"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return nil, err
	}

	return response.Rules, nil
}

func getHallOfFameFromRegistry(registryURL string) ([]*HallOfFameEntry, error) {
	resp, err := http.Get(registryURL + "/halloffame")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned status %d", resp.StatusCode)
	}

	var response struct {
		Success bool              `json:"success"`
		Entries []*HallOfFameEntry `json:"entries"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return nil, err
	}

	return response.Entries, nil
}
