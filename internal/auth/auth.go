package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type AuthConfig struct {
	Token     string    `yaml:"token"`
	ExpiresAt time.Time `yaml:"expires_at"`
	Username  string    `yaml:"username"`
}

type AuthStatus struct {
	Authenticated bool      `json:"authenticated"`
	Username      string    `json:"username"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func GetConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".aisec", "config.yaml")
}

func ensureConfigDir() error {
	configPath := GetConfigPath()
	configDir := filepath.Dir(configPath)
	return os.MkdirAll(configDir, 0755)
}

func saveConfig(config AuthConfig) error {
	if err := ensureConfigDir(); err != nil {
		return err
	}

	configPath := GetConfigPath()
	file, err := os.Create(configPath)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := yaml.NewEncoder(file)
	return encoder.Encode(config)
}

func loadConfig() (AuthConfig, error) {
	var config AuthConfig

	configPath := GetConfigPath()
	file, err := os.Open(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return config, nil
		}
		return config, err
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	err = decoder.Decode(&config)
	return config, err
}

func Login() (string, error) {
	fmt.Println("🔐 Opening GitHub OAuth in your browser...")
	fmt.Println("📋 Please copy the authorization token and paste it below:")

	var token string
	fmt.Print("Token: ")
	fmt.Scanln(&token)

	if token == "" {
		return "", fmt.Errorf("no token provided")
	}

	// TODO: Validate token with GitHub API
	// For now, we'll create a mock config
	config := AuthConfig{
		Token:     token,
		ExpiresAt: time.Now().Add(24 * time.Hour),
		Username:  "github_user", // TODO: Get from GitHub API
	}

	if err := saveConfig(config); err != nil {
		return "", fmt.Errorf("failed to save config: %w", err)
	}

	return token, nil
}

func Logout() error {
	configPath := GetConfigPath()
	if err := os.Remove(configPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func GetStatus() (AuthStatus, error) {
	config, err := loadConfig()
	if err != nil {
		return AuthStatus{}, err
	}

	status := AuthStatus{
		Authenticated: false,
	}

	if config.Token != "" && time.Now().Before(config.ExpiresAt) {
		status.Authenticated = true
		status.Username = config.Username
		status.ExpiresAt = config.ExpiresAt
	}

	return status, nil
}

func GetToken() (string, error) {
	config, err := loadConfig()
	if err != nil {
		return "", err
	}

	if config.Token == "" {
		return "", fmt.Errorf("not authenticated")
	}

	if time.Now().After(config.ExpiresAt) {
		return "", fmt.Errorf("token expired")
	}

	return config.Token, nil
}
