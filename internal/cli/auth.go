package cli

import (
	"fmt"

	"github.com/aisec/platform/internal/auth"
	"github.com/spf13/cobra"
)

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Authentication commands",
	Long:  "Manage authentication with the AISec platform",
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate with AISec",
	Long:  "Login to the AISec platform using GitHub OAuth",
	RunE: func(cmd *cobra.Command, args []string) error {
		_, err := auth.Login()
		if err != nil {
			return fmt.Errorf("login failed: %w", err)
		}

		fmt.Println("✅ Successfully authenticated!")
		fmt.Printf("Token saved to: %s\n", auth.GetConfigPath())
		return nil
	},
}

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Logout from AISec",
	Long:  "Remove stored authentication credentials",
	RunE: func(cmd *cobra.Command, args []string) error {
		err := auth.Logout()
		if err != nil {
			return fmt.Errorf("logout failed: %w", err)
		}

		fmt.Println("✅ Successfully logged out!")
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check authentication status",
	Long:  "Display current authentication status",
	RunE: func(cmd *cobra.Command, args []string) error {
		status, err := auth.GetStatus()
		if err != nil {
			return fmt.Errorf("failed to get auth status: %w", err)
		}

		if status.Authenticated {
			fmt.Printf("✅ Authenticated as %s\n", status.Username)
			fmt.Printf("Token expires: %s\n", status.ExpiresAt.Format("2006-01-02 15:04:05"))
		} else {
			fmt.Println("❌ Not authenticated")
			fmt.Println("Run 'aisec auth login' to authenticate")
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(authCmd)
	authCmd.AddCommand(loginCmd)
	authCmd.AddCommand(logoutCmd)
	authCmd.AddCommand(statusCmd)
}
