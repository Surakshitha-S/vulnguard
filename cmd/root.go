// cmd/root.go
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "vulnguard",
	Short: "A vulnerability scanning tool",
	Long: `Vulnguard is a CLI tool for detecting and managing vulnerabilities in your projects.
Complete documentation is available at https://example.com/vulnguard`,
	// Uncomment the following line if your bare application has an action associated with it:
	// Run: func(cmd *cobra.Command, args []string) { },
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	// Here you will define your flags and configuration settings.
	// Cobra supports persistent flags, which, if defined here,
	// will be global for your application.

	// Example: Add a persistent flag
	rootCmd.PersistentFlags().String("config", "", "config file (default is $HOME/.vulnguard.yaml)")

	// Cobra also supports local flags, which will only run
	// when this action is called directly.
	rootCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")

	// Bind Viper to the flags (for config file support)
	viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config"))
	viper.SetConfigName("vulnguard")        // name of config file (without extension)
	viper.AddConfigPath("$HOME/.vulnguard") // path to look for the config file in
	viper.AutomaticEnv()                    // read in environment variables that match

	// If a config file is found, read it in
	if err := viper.ReadInConfig(); err == nil {
		fmt.Println("Using config file:", viper.ConfigFileUsed())
	}
}
