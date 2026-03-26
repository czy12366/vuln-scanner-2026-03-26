package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/secscan/vuln-scanner/internal/brute"
	"github.com/secscan/vuln-scanner/internal/config"
	"github.com/secscan/vuln-scanner/internal/discovery"
	"github.com/secscan/vuln-scanner/internal/model"
	"github.com/secscan/vuln-scanner/internal/poc"
	"github.com/secscan/vuln-scanner/internal/portscan"
	"github.com/secscan/vuln-scanner/internal/report"
	"github.com/secscan/vuln-scanner/internal/webprobe"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "执行内网漏洞扫描",
	Example: `  vuln-scanner scan -t 192.168.1.0/24
  vuln-scanner scan -t 192.168.1.1-254 -p 1-65535 -c 200
  vuln-scanner scan -t 192.168.1.0/24 --user-dict users.txt --pass-dict pass.txt
  vuln-scanner scan -t 192.168.1.0/24 --poc-dir ./pocs --skip-brute
  vuln-scanner scan -t 192.168.1.0/24 -o ./report -f xlsx,html,json`,
	RunE: runScan,
}

var scanOpts config.ScanOptions

const wideScanDiscoveryPortThreshold = 1024

func init() {
	rootCmd.AddCommand(scanCmd)

	scanCmd.Flags().StringVarP(&scanOpts.Target, "target", "t", "", "扫描目标: IP/CIDR/范围 (必填, 如 192.168.1.0/24 或 192.168.1.1-254)")
	scanCmd.MarkFlagRequired("target")

	scanCmd.Flags().StringVarP(&scanOpts.Ports, "ports", "p", "top1000", "端口范围: top100/top1000/1-65535/22,80,443")
	scanCmd.Flags().IntVarP(&scanOpts.Concurrency, "concurrency", "c", 100, "并发数")
	scanCmd.Flags().IntVar(&scanOpts.Timeout, "timeout", 3000, "超时时间(毫秒)")
	scanCmd.Flags().IntVar(&scanOpts.BruteTimeout, "brute-timeout", 5000, "爆破超时时间(毫秒)")

	scanCmd.Flags().StringVar(&scanOpts.UserDict, "user-dict", "", "用户名名字典路径(默认使用内置字典)")
	scanCmd.Flags().StringVar(&scanOpts.PassDict, "pass-dict", "", "密码字典路径(默认使用内置字典)")

	scanCmd.Flags().StringVar(&scanOpts.PocDir, "poc-dir", "", "POC模板目录路径(默认使用内置POC)")
	scanCmd.Flags().StringVar(&scanOpts.PocTags, "poc-tags", "", "POC标签过滤(如 rce,sqli,xss)")
	scanCmd.Flags().StringVar(&scanOpts.PocSeverity, "poc-severity", "critical,high,medium", "漏洞严重度过滤(critical/high/medium/low/info)")

	scanCmd.Flags().BoolVar(&scanOpts.SkipPing, "skip-ping", false, "跳过存活探测")
	scanCmd.Flags().BoolVar(&scanOpts.SkipWeb, "skip-web", false, "跳过Web探测")
	scanCmd.Flags().BoolVar(&scanOpts.SkipPoc, "skip-poc", false, "跳过POC漏洞检测")
	scanCmd.Flags().BoolVar(&scanOpts.SkipBrute, "skip-brute", false, "跳过弱口令爆破")
	scanCmd.Flags().StringVar(&scanOpts.BruteProtocols, "brute-protocols", "ssh,ftp,mysql,redis,mssql,smb,rdp,mongodb,telnet", "爆破协议列表")

	scanCmd.Flags().StringVarP(&scanOpts.OutputDir, "output", "o", "", "报告输出目录 (默认: ./report_时间戳)")
	scanCmd.Flags().StringVarP(&scanOpts.Format, "format", "f", "xlsx,html,json,txt", "报告格式: xlsx,html,json,txt")
	scanCmd.Flags().StringVar(&scanOpts.Mode, "mode", "standard", "扫描模式: fast/standard/full")
}

func runScan(cmd *cobra.Command, args []string) error {
	startTime := time.Now()

	loadConfigToOpts(cmd, &scanOpts)
	applyMode(&scanOpts)

	if scanOpts.OutputDir == "" {
		scanOpts.OutputDir = fmt.Sprintf("./report_%s", time.Now().Format("20060102_150405"))
	}
	if err := os.MkdirAll(scanOpts.OutputDir, 0755); err != nil {
		return fmt.Errorf("创建输出目录失败: %v", err)
	}

	result := &report.ScanResult{
		StartTime:  startTime,
		Target:     scanOpts.Target,
		ScanConfig: scanOpts,
	}

	color.Yellow("[*] 扫描目标: %s", scanOpts.Target)
	color.Yellow("[*] 扫描模式: %s | 并发: %d | 超时: %dms", scanOpts.Mode, scanOpts.Concurrency, scanOpts.Timeout)
	color.Yellow("[*] 报告目录: %s", scanOpts.OutputDir)
	fmt.Println(strings.Repeat("-", 60))

	allTargets, err := discovery.ExpandTargets(scanOpts.Target)
	if err != nil {
		return err
	}
	ports := config.ParsePorts(scanOpts.Ports)
	useDirectPortScan := shouldUseDirectPortScan(scanOpts, len(allTargets), len(ports))

	var hosts []string
	if useDirectPortScan {
		color.Cyan("\n[阶段1/5] 主机存活探测...")
		color.Yellow("[*] 目标数: %d | 端口数: %d", len(allTargets), len(ports))
		color.Yellow("[*] 宽端口范围下跳过独立存活探测，直接以端口扫描结果确认活机")
		hosts = allTargets
	} else {
		color.Cyan("\n[阶段1/5] 主机存活探测...")
		hosts, err = discovery.Discover(scanOpts)
		if err != nil {
			return err
		}
		result.AliveHosts = hosts
		color.Green("[+] 发现存活主机: %d 个", len(hosts))
		if len(hosts) == 0 {
			color.Yellow("[!] 未发现存活主机，扫描结束")
			return nil
		}
		report.SaveAll(result, scanOpts)
	}

	color.Cyan("\n[阶段2/5] 端口扫描 + 服务识别...")
	portResults, err := portscan.Scan(hosts, scanOpts)
	if err != nil {
		return err
	}
	result.PortResults = portResults

	if useDirectPortScan {
		result.AliveHosts = make([]string, 0, len(portResults))
		for _, pr := range portResults {
			result.AliveHosts = append(result.AliveHosts, pr.IP)
		}
		color.Green("[+] 根据开放端口确认活机: %d 个", len(result.AliveHosts))
	}

	totalPorts := 0
	for _, pr := range portResults {
		totalPorts += len(pr.OpenPorts)
	}
	color.Green("[+] 发现开放端口: %d 个", totalPorts)
	report.SaveAll(result, scanOpts)

	if !scanOpts.SkipWeb {
		color.Cyan("\n[阶段3/5] Web服务探测...")
		webResults, err := webprobe.Probe(portResults, scanOpts)
		if err != nil {
			color.Yellow("[!] Web探测出错: %v", err)
		} else {
			result.WebResults = webResults
			color.Green("[+] 发现 Web 服务: %d 个", len(webResults))
		}
		report.SaveAll(result, scanOpts)
	} else {
		color.Yellow("[跳过] Web探测")
	}

	modelHosts := toModelHosts(portResults, result.WebResults)

	if !scanOpts.SkipPoc {
		color.Cyan("\n[阶段4/5] POC漏洞检测...")
		vulns := poc.RunPocs(modelHosts, scanOpts.PocDir, scanOpts.PocTags, scanOpts.PocSeverity, scanOpts.Timeout)
		result.Vulnerabilities = vulns
		color.Green("[+] 发现漏洞: %d 个", len(vulns))
		report.SaveAll(result, scanOpts)
	} else {
		color.Yellow("[跳过] POC漏洞检测")
	}

	if !scanOpts.SkipBrute {
		color.Cyan("\n[阶段5/5] 弱口令爆破...")
		creds := brute.Run(modelHosts, scanOpts)
		result.WeakCredentials = creds
		color.Green("[+] 发现弱口令: %d 个", len(creds))
		report.SaveAll(result, scanOpts)
	} else {
		color.Yellow("[跳过] 弱口令爆破")
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(startTime)

	color.Cyan("\n[报告] 正在生成最终报告...")
	if err := report.Generate(result, scanOpts); err != nil {
		return fmt.Errorf("报告生成失败: %v", err)
	}

	fmt.Println(strings.Repeat("-", 60))
	color.Green("[完成] 扫描结束，耗时: %s", result.Duration.Round(time.Second))
	color.Green("[完成] 报告已保存至: %s", scanOpts.OutputDir)

	return nil
}

func shouldUseDirectPortScan(opts config.ScanOptions, hostCount, portCount int) bool {
	if opts.SkipPing {
		return true
	}
	if portCount > wideScanDiscoveryPortThreshold {
		return true
	}
	if hostCount*portCount > 200000 {
		return true
	}
	return false
}

func toModelHosts(hosts []portscan.HostResult, webResults []webprobe.WebResult) []model.HostResult {
	webIndex := make(map[string]*webprobe.WebResult, len(webResults))
	for i := range webResults {
		key := fmt.Sprintf("%s:%d", webResults[i].IP, webResults[i].Port)
		webIndex[key] = &webResults[i]
	}

	var result []model.HostResult
	for _, h := range hosts {
		mh := model.HostResult{
			IP:     h.IP,
			OS:     h.OS,
			Status: "alive",
			Risk:   "info",
		}
		for _, p := range h.OpenPorts {
			pi := model.PortInfo{
				Port:    p.Port,
				Proto:   "tcp",
				State:   "open",
				Service: p.Service,
				Version: p.Version,
				Banner:  p.Banner,
			}

			key := fmt.Sprintf("%s:%d", h.IP, p.Port)
			if wr, ok := webIndex[key]; ok {
				pi.WebInfo = &model.WebInfo{
					URL:         wr.URL,
					StatusCode:  wr.StatusCode,
					Title:       wr.Title,
					Server:      wr.Server,
					Fingerprint: wr.TechStack,
				}
				pi.TLS = wr.Scheme == "https"
				if pi.Service == "unknown" || pi.Service == "" {
					if wr.Scheme == "https" {
						pi.Service = "https"
					} else {
						pi.Service = "http"
					}
				}
			}
			mh.Ports = append(mh.Ports, pi)
		}
		result = append(result, mh)
	}
	return result
}

func applyMode(opts *config.ScanOptions) {
	switch opts.Mode {
	case "fast":
		if opts.Ports == "top1000" {
			opts.Ports = "top100"
		}
		if opts.Concurrency == 100 {
			opts.Concurrency = 200
		}
		opts.SkipPoc = true
		opts.SkipBrute = true
	case "full":
		if opts.Ports == "top1000" {
			opts.Ports = "1-65535"
		}
		if opts.Concurrency == 100 {
			opts.Concurrency = 50
		}
	}
}

func loadConfigToOpts(cmd *cobra.Command, opts *config.ScanOptions) {
	if !cmd.Flags().Changed("mode") && viper.IsSet("scan.mode") {
		opts.Mode = viper.GetString("scan.mode")
	}
	if !cmd.Flags().Changed("ports") && viper.IsSet("scan.ports") {
		opts.Ports = viper.GetString("scan.ports")
	}
	if !cmd.Flags().Changed("concurrency") && viper.IsSet("scan.concurrency") {
		opts.Concurrency = viper.GetInt("scan.concurrency")
	}
	if !cmd.Flags().Changed("timeout") && viper.IsSet("scan.timeout") {
		opts.Timeout = viper.GetInt("scan.timeout")
	}
	if !cmd.Flags().Changed("brute-timeout") && viper.IsSet("scan.brute_timeout") {
		opts.BruteTimeout = viper.GetInt("scan.brute_timeout")
	}
	if !cmd.Flags().Changed("user-dict") && viper.IsSet("wordlists.usernames") {
		if v := viper.GetString("wordlists.usernames"); v != "" {
			opts.UserDict = v
		}
	}
	if !cmd.Flags().Changed("pass-dict") && viper.IsSet("wordlists.passwords") {
		if v := viper.GetString("wordlists.passwords"); v != "" {
			opts.PassDict = v
		}
	}
	if !cmd.Flags().Changed("poc-dir") && viper.IsSet("poc.dir") {
		if v := viper.GetString("poc.dir"); v != "" {
			opts.PocDir = v
		}
	}
	if !cmd.Flags().Changed("poc-tags") && viper.IsSet("poc.tags") {
		if v := viper.GetString("poc.tags"); v != "" {
			opts.PocTags = v
		}
	}
	if !cmd.Flags().Changed("poc-severity") && viper.IsSet("poc.severity") {
		opts.PocSeverity = viper.GetString("poc.severity")
	}
	if !cmd.Flags().Changed("output") && viper.IsSet("output.dir") {
		if v := viper.GetString("output.dir"); v != "" {
			opts.OutputDir = v
		}
	}
	if !cmd.Flags().Changed("format") && viper.IsSet("output.format") {
		if v := viper.GetString("output.format"); v != "" {
			opts.Format = v
		}
	}
	if !cmd.Flags().Changed("skip-ping") && viper.IsSet("scan.skip_ping") {
		opts.SkipPing = viper.GetBool("scan.skip_ping")
	}
	if !cmd.Flags().Changed("skip-web") && viper.IsSet("scan.skip_web") {
		opts.SkipWeb = viper.GetBool("scan.skip_web")
	}
	if !cmd.Flags().Changed("skip-poc") && viper.IsSet("scan.skip_poc") {
		opts.SkipPoc = viper.GetBool("scan.skip_poc")
	}
	if !cmd.Flags().Changed("skip-brute") && viper.IsSet("scan.skip_brute") {
		opts.SkipBrute = viper.GetBool("scan.skip_brute")
	}
	if !cmd.Flags().Changed("brute-protocols") && viper.IsSet("scan.brute_protocols") {
		if v := viper.GetString("scan.brute_protocols"); v != "" {
			opts.BruteProtocols = v
		}
	}
}
