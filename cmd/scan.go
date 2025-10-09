// cmd/scan.go
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// scanCmd represents the scan command
var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan for vulnerabilities",
	Long: `Scan a project, directory, or Docker image for vulnerabilities.
Example: vulnguard scan -i hello-world --ai`,
	Run: func(cmd *cobra.Command, args []string) {
		input, err := cmd.Flags().GetString("input")
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error getting input flag:", err)
			os.Exit(1)
		}
		if input == "" {
			fmt.Fprintln(os.Stderr, "Error: input flag (-i/--input) is required. Example: vulnguard scan -i hello-world")
			os.Exit(1)
		}

		aiEnabled, _ := cmd.Flags().GetBool("ai")
		fmt.Printf("Scanning input '%s' for vulnerabilities...\n", input)
		if aiEnabled {
			fmt.Println("AI mode enabled: Using advanced analysis.")
			// Add AI-specific logic here (e.g., integrate with an AI API for vuln prioritization)
		} else {
			fmt.Println("Standard scan mode.")
			// Add standard scanning logic here (e.g., run 'trivy image hello-world' via exec)
		}
		// Placeholder output—replace with real results
		fmt.Println("Scan complete. No vulnerabilities found. (Implement actual scanning!)")
	},
}

func init() {
	// Add the scan command to the root command
	rootCmd.AddCommand(scanCmd)

	// Define flags for the scan command
	scanCmd.Flags().StringP("input", "i", "", "Input path, directory, or Docker image to scan (required)")
	scanCmd.Flags().Bool("ai", false, "Enable AI-powered vulnerability analysis")
	// Mark input as required (Cobra will auto-error if missing)
	scanCmd.MarkFlagRequired("input")
}
