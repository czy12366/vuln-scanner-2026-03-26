package cmd

import (
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var cfgFile string
var acceptTerms bool

var banner = `
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
██║   ██║██║   ██║██║     ████╗  ██║    ██╔════╝██╔════╝██╔══██╗████╗  ██║
██║   ██║██║   ██║██║     ██╔██╗ ██║    ███████╗██║     ███████║██╔██╗ ██║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║    ╚════██║██║     ██╔══██║██║╚██╗██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║    ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
                    内网漏洞扫描工具 v1.0.0  |  仅限授权使用
`

var disclaimer = `
【免责声明】
本工具仅供授权的安全审计、渗透测试及网络安全研究使用。
使用本工具前，您必须获得目标系统所有者的明确书面授权。
未经授权使用本工具对任何系统进行扫描属于违法行为。
使用本工具产生的一切后果由使用者自行承担，作者不承担任何法律责任。
`

var rootCmd = &cobra.Command{
	Use:   "vuln-scanner",
	Short: "内网漏洞扫描工具 - 集成端口扫描/Web探测/POC检测/弱口令爆破",
	Long:  banner,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Name() == "help" || cmd.Name() == "version" {
			return nil
		}
		if !acceptTerms {
			fmt.Println(disclaimer)
			fmt.Print("是否同意以上条款并确认已获得授权？[y/N]: ")
			var input string
			fmt.Scanln(&input)
			if input != "y" && input != "Y" && input != "yes" {
				fmt.Println("已取消操作。")
				os.Exit(0)
			}
		}
		return nil
	},
}

func Execute() {
	color.Cyan(banner)
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "配置文件路径 (默认: ./config.yaml)")
	rootCmd.PersistentFlags().BoolVar(&acceptTerms, "accept-terms", false, "跳过免责声明确认")
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.AddConfigPath(".")
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
	}
	viper.AutomaticEnv()
	viper.ReadInConfig()
}
