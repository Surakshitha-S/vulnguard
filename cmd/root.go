package cmd

import (
"fmt"
"os"

"github.com/Surakshitha-S/vulnguard/internal/ai"
"github.com/Surakshitha-S/vulnguard/internal/analyzer"
"github.com/Surakshitha-S/vulnguard/internal/db"
"github.com/Surakshitha-S/vulnguard/internal/fetcher"
"github.com/Surakshitha-S/vulnguard/internal/report"
"github.com/Surakshitha-S/vulnguard/internal/verify"
"github.com/spf13/cobra"
"github.com/spf13/viper"
"github.com/sirupsen/logrus"
)

// Global flags (shared across commands)
var imageFlag string
var outputFlag string
var aiFlag bool
var verifyFlag bool

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
Use:   "vulnguard",
Short: "Next-gen container vulnerability scanner",
Long: VulnGuard: Smarter than Trivy with AI predictions, provenance verification, and detailed reports.
Complete documentation at https://github.com/Surakshitha-S/vulnguard,
Run: func(cmd *cobra.Command, args []string) {
fmt.Println("VulnGuard CLI ready. Use 'scan' command to start.")
fmt.Println("Example: vulnguard scan -i debian:bullseye --ai --verify -o report.json")
},
}

// scanCmd represents the 'scan' subcommand
var scanCmd = &cobra.Command{
Use:   "scan",
Short: "Scan a Docker image for vulnerabilities",
Long: Scan pulls the image, analyzes packages/binaries/configs for CVEs,
optionally uses AI for zero-day predictions, verifies signatures/provenance,
and generates a JSON/SARIF/CycloneDX report.,
Run: func(cmd *cobra.Command, args []string) {
if imageFlag == "" {
fmt.Println("Error: --image (-i) flag is required. Example: -i debian:bullseye")
os.Exit(1)
}

logrus.Infof("🚀 Starting VulnGuard scan on image: %s", imageFlag)
logrus.Infof("📊 Output: %s | AI: %t | Verify: %t", outputFlag, aiFlag, verifyFlag)

// Step 1: Fetch image (calls internal/fetcher – implement in Phase 3)
tempDir, err := fetcher.FetchImage(imageFlag)
if err != nil {
logrus.Errorf("❌ Fetch error: %v", err)
os.Exit(1)
}
defer os.RemoveAll(tempDir)  // Clean up temp files

// Step 2: Init DB (calls internal/db – implement in Phase 3)
if err := db.InitDB("vulns.db"); err != nil {
logrus.Errorf("❌ DB init error: %v", err)
os.Exit(1)
}

// Step 3: Analyze for vulns (calls internal/analyzer – implement in Phase 3)
vulns, err := analyzer.Analyze(tempDir)
if err != nil {
logrus.Errorf("❌ Analyze error: %v", err)
os.Exit(1)
}

// Step 4: Verify image (if enabled – calls internal/verify)
if verifyFlag {
isValid, err := verify.VerifyImage(imageFlag)
if err != nil {
logrus.Warnf("⚠️ Verify warning: %v", err)
}
logrus.Infof("🔒 Image verified: %t", isValid)
if !isValid {
vulns = append(vulns, "🚨 Image provenance failed - potential supply-chain risk!")
}
}

// Step 5: AI analysis (if enabled – calls internal/ai)
if aiFlag {
aiInsights := ai.AnalyzeVulns(vulns)
vulns = append(vulns, aiInsights...)
logrus.Info("🤖 AI analysis complete")
}

// Step 6: Generate report (calls internal/report)
if err := report.GenerateReport(vulns, outputFlag); err != nil {
logrus.Errorf("❌ Report error: %v", err)
os.Exit(1)
}

logrus.Info("✅ Scan complete!")
fmt.Printf("📄 Detailed report saved to: %s\n", outputFlag)
fmt.Printf("🔍 Found %d potential issues\n", len(vulns))
},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() error {
// Add the scan subcommand to root
rootCmd.AddCommand(scanCmd)

// Define flags for the scan command (VulnGuard-specific)
scanCmd.Flags().StringVarP(&imageFlag, "image", "i", "", "Docker image to scan (required, e.g., nginx:alpine)")
scanCmd.Flags().StringVarP(&outputFlag, "output", "o", "report.json", "Output report file (JSON, SARIF, or CycloneDX)")
scanCmd.Flags().BoolVarP(&aiFlag, "ai", "a", false, "Enable AI analysis for zero-day predictions (requires OpenAI API key in config.yaml)")
scanCmd.Flags().BoolVarP(&verifyFlag, "verify", "v", false, "Verify image signatures and provenance (e.g., via Cosign/Sigstore)")

// Viper config setup (enhanced from template)
viper.SetConfigName("config")  // Changed from "vulnguard" to match our config.yaml
viper.SetConfigType("yaml")
viper.AddConfigPath(".")  // Look in project root (changed from C:\Users\sushm/.vulnguard)
viper.AutomaticEnv()  // Support env vars (e.g., VULNGUARD_AI_KEY)

// Bind the config flag (kept from template, but customized)
rootCmd.PersistentFlags().String("config", "", "config file (default is config.yaml in project root)")
viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config"))

// If a config file is found, read it in
if err := viper.ReadInConfig(); err == nil {
fmt.Printf("📁 Using config file: %s\n", viper.ConfigFileUsed())
} else {
logrus.Warnf("⚠️ No config file found: %v (using defaults)", err)
}

// Logging setup (new: From config or default)
logrus.SetFormatter(&logrus.TextFormatter{FullTimestamp: true})
logLevel := viper.GetString("log.level")
if logLevel == "" {
logLevel = "info"
}
level, err := logrus.ParseLevel(logLevel)
if err != nil {
level = logrus.InfoLevel  // Default
}
logrus.SetLevel(level)

// Removed placeholder flag (toggle) – not needed for VulnGuard

return rootCmd.Execute()
}

// init() is called automatically (kept from template, but empty now – add global init if needed)
func init() {
// Future: Global setup (e.g., version flag)
cobra.OnInitialize(initConfig)
}

// initConfig runs the Viper initialization (kept and enhanced from template)
func initConfig() {
// Already handled in Execute() for simplicity
}