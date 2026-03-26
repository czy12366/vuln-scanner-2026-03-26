package report

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/secscan/vuln-scanner/internal/config"
	"github.com/secscan/vuln-scanner/internal/model"
	"github.com/secscan/vuln-scanner/internal/portscan"
	"github.com/secscan/vuln-scanner/internal/webprobe"
	"github.com/xuri/excelize/v2"
)

// ScanResult 汇总所有阶段的扫描结果
type ScanResult struct {
	StartTime       time.Time
	EndTime         time.Time
	Duration        time.Duration
	Target          string
	ScanConfig      config.ScanOptions
	AliveHosts      []string
	PortResults     []portscan.HostResult
	WebResults      []webprobe.WebResult
	Vulnerabilities []model.VulnResult
	WeakCredentials []model.WeakCred
}

// toModel 将ScanResult转换为报告用model
func (sr *ScanResult) toModel() *model.ScanResult {
	m := &model.ScanResult{
		StartTime: sr.StartTime,
		EndTime:   sr.EndTime,
		Target:    sr.Target,
		ScanOptions: map[string]string{
			"mode":        sr.ScanConfig.Mode,
			"ports":       sr.ScanConfig.Ports,
			"concurrency": fmt.Sprintf("%d", sr.ScanConfig.Concurrency),
		},
	}

	// 转换主机
	for _, pr := range sr.PortResults {
		h := model.HostResult{
			IP:     pr.IP,
			OS:     pr.OS,
			Status: "alive",
			Risk:   "info",
		}
		for _, p := range pr.OpenPorts {
			pi := model.PortInfo{
				Port:    p.Port,
				Proto:   "tcp",
				State:   "open",
				Service: p.Service,
				Version: p.Version,
				Banner:  p.Banner,
			}
			// 匹配Web结果
			for _, wr := range sr.WebResults {
				if wr.IP == pr.IP && wr.Port == p.Port {
					pi.WebInfo = &model.WebInfo{
						URL:         wr.URL,
						StatusCode:  wr.StatusCode,
						Title:       wr.Title,
						Server:      wr.Server,
						Fingerprint: wr.TechStack,
					}
					break
				}
			}
			h.Ports = append(h.Ports, pi)
		}
		m.Hosts = append(m.Hosts, h)
	}

	// 漏洞直接追加（已是model类型）
	m.Vulns = append(m.Vulns, sr.Vulnerabilities...)

	// 弱口令直接追加（已是model类型）
	m.WeakCreds = append(m.WeakCreds, sr.WeakCredentials...)

	return m
}

// Generate 根据格式生成报告
func Generate(result *ScanResult, opts config.ScanOptions) error {
	outputDir := opts.OutputDir
	format := opts.Format
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return err
	}

	m := result.toModel()
	// 最终报告使用扫描结束时间作为时间戳
	ts := result.EndTime.Format("20060102_150405")
	if ts == "00010101_000000" {
		ts = time.Now().Format("20060102_150405")
	}

	formats := strings.Split(strings.ToLower(format), ",")
	for _, f := range formats {
		f = strings.TrimSpace(f)
		var err error
		switch f {
		case "xlsx", "excel":
			err = generateExcel(m, outputDir, ts)
		case "json":
			err = generateJSON(m, outputDir, ts)
		case "txt", "text":
			err = generateTXT(m, outputDir, ts)
		case "html":
			err = generateHTML(m, outputDir, ts)
		}
		if err != nil {
			color.Red("[!] 生成 %s 报告失败: %v", f, err)
		} else {
			color.Green("[+] 已生成: %s", filepath.Join(outputDir, fmt.Sprintf("report_%s.%s", ts, f)))
		}
	}
	return nil
}

// SaveJSON 实时保存中间结果（每个阶段完成后调用）
func SaveJSON(result *ScanResult, dir string) {
	if dir == "" {
		return
	}
	os.MkdirAll(dir, 0755)
	ts := time.Now().Format("20060102_150405")
	generateJSON(result.toModel(), dir, ts)
}

// SaveAll 在每个阶段结束后覆盖写入中间报告（固定文件名 report_progress.*，不产生重复文件）
func SaveAll(result *ScanResult, opts config.ScanOptions) {
	if opts.OutputDir == "" {
		return
	}
	os.MkdirAll(opts.OutputDir, 0755)
	m := result.toModel()
	// 固定文件名，每次覆盖，避免每阶段生成带时间戳的重复文件
	const ts = "progress"
	formats := strings.Split(strings.ToLower(opts.Format), ",")
	for _, f := range formats {
		f = strings.TrimSpace(f)
		switch f {
		case "xlsx", "excel":
			generateExcel(m, opts.OutputDir, ts)
		case "json":
			generateJSON(m, opts.OutputDir, ts)
		case "txt", "text":
			generateTXT(m, opts.OutputDir, ts)
		case "html":
			generateHTML(m, opts.OutputDir, ts)
		}
	}
}

func generateJSON(result *model.ScanResult, dir string, ts string) error {
	path := filepath.Join(dir, fmt.Sprintf("report_%s.json", ts))
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func generateTXT(result *model.ScanResult, dir string, ts string) error {
	path := filepath.Join(dir, fmt.Sprintf("report_%s.txt", ts))
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	fmt.Fprintf(f, "========================================\n")
	fmt.Fprintf(f, "       内网漏洞扫描报告\n")
	fmt.Fprintf(f, "========================================\n")
	fmt.Fprintf(f, "扫描目标: %s\n", result.Target)
	fmt.Fprintf(f, "开始时间: %s\n", result.StartTime.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(f, "结束时间: %s\n", result.EndTime.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(f, "耗时: %s\n", result.EndTime.Sub(result.StartTime).Round(time.Second))
	fmt.Fprintf(f, "存活主机: %d\n", len(result.Hosts))
	fmt.Fprintf(f, "漏洞数量: %d\n", len(result.Vulns))
	fmt.Fprintf(f, "弱口令数量: %d\n", len(result.WeakCreds))
	fmt.Fprintf(f, "\n--- 主机列表 ---\n")
	for _, h := range result.Hosts {
		fmt.Fprintf(f, "\n[%s] %s (%s)\n", h.IP, h.Hostname, h.OS)
		for _, p := range h.Ports {
			fmt.Fprintf(f, "  %d/%s  %s  %s\n", p.Port, p.Proto, p.Service, p.Version)
			if p.WebInfo != nil {
				fmt.Fprintf(f, "    Web: [%d] %s  指纹: %s\n", p.WebInfo.StatusCode, p.WebInfo.Title, strings.Join(p.WebInfo.Fingerprint, ","))
			}
		}
	}
	fmt.Fprintf(f, "\n--- 漏洞列表 ---\n")
	for _, v := range result.Vulns {
		fmt.Fprintf(f, "[%s] %s:%d  %s  %s  %s\n", model.SeverityLabel[v.Severity], v.IP, v.Port, v.VulnName, v.CVE, v.Description)
		if v.PocFile != "" {
			fmt.Fprintf(f, "      POC文件: %s\n", v.PocFile)
		}
	}
	fmt.Fprintf(f, "\n--- 弱口令列表 ---\n")
	for _, c := range result.WeakCreds {
		fmt.Fprintf(f, "%s:%d  [%s]  %s / %s\n", c.IP, c.Port, c.Service, c.Username, c.Password)
	}
	return nil
}

func generateExcel(result *model.ScanResult, dir string, ts string) error {
	f := excelize.NewFile()
	defer f.Close()

	// 样式
	headerStyle, _ := f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "FFFFFF", Size: 11},
		Fill:      excelize.Fill{Type: "pattern", Color: []string{"2E4057"}, Pattern: 1},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
		Border:    []excelize.Border{{Type: "thin", Color: "FFFFFF", Style: 1}},
	})

	severityStyles := map[string]int{}
	for sev, hexColor := range model.SeverityColor {
		st, _ := f.NewStyle(&excelize.Style{
			Font: &excelize.Font{Bold: true, Color: "FFFFFF"},
			Fill: excelize.Fill{Type: "pattern", Color: []string{hexColor}, Pattern: 1},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		severityStyles[sev] = st
	}

	// Sheet1: 执行摘要
	writeSummarySheet(f, result, headerStyle)
	// Sheet2: 主机列表
	writeHostsSheet(f, result, headerStyle)
	// Sheet3: 端口服务
	writePortsSheet(f, result, headerStyle)
	// Sheet4: 漏洞详情
	writeVulnsSheet(f, result, headerStyle, severityStyles)
	// Sheet5: 弱口令
	writeWeakCredsSheet(f, result, headerStyle)

	// 删除默认Sheet1
	f.DeleteSheet("Sheet1")

	path := filepath.Join(dir, fmt.Sprintf("report_%s.xlsx", ts))
	return f.SaveAs(path)
}

func writeSummarySheet(f *excelize.File, result *model.ScanResult, headerStyle int) {
	sheet := "执行摘要"
	f.NewSheet(sheet)

	rows := [][]interface{}{
		{"扫描报告", "内网漏洞扫描报告"},
		{"扫描目标", result.Target},
		{"开始时间", result.StartTime.Format("2006-01-02 15:04:05")},
		{"结束时间", result.EndTime.Format("2006-01-02 15:04:05")},
		{"耗时", result.EndTime.Sub(result.StartTime).Round(time.Second).String()},
		{"存活主机数", len(result.Hosts)},
		{"发现漏洞数", len(result.Vulns)},
		{"弱口令数量", len(result.WeakCreds)},
	}
	for i, row := range rows {
		cell, _ := excelize.CoordinatesToCellName(1, i+1)
		f.SetCellValue(sheet, cell, row[0])
		f.SetCellStyle(sheet, cell, cell, headerStyle)
		cell2, _ := excelize.CoordinatesToCellName(2, i+1)
		f.SetCellValue(sheet, cell2, row[1])
	}
	f.SetColWidth(sheet, "A", "A", 20)
	f.SetColWidth(sheet, "B", "B", 40)
}

func writeHostsSheet(f *excelize.File, result *model.ScanResult, headerStyle int) {
	sheet := "主机列表"
	f.NewSheet(sheet)
	headers := []string{"IP地址", "主机名", "MAC地址", "操作系统", "状态", "开放端口数", "风险等级"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
		f.SetCellStyle(sheet, cell, cell, headerStyle)
	}
	for i, host := range result.Hosts {
		row := i + 2
		data := []interface{}{host.IP, host.Hostname, host.MAC, host.OS, host.Status, len(host.Ports), model.SeverityLabel[host.Risk]}
		for j, d := range data {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			f.SetCellValue(sheet, cell, d)
		}
	}
	f.SetColWidth(sheet, "A", "G", 18)
}

func writePortsSheet(f *excelize.File, result *model.ScanResult, headerStyle int) {
	sheet := "端口服务"
	f.NewSheet(sheet)
	headers := []string{"IP地址", "端口", "协议", "状态", "服务", "版本", "Web标题", "Web指纹", "Banner"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
		f.SetCellStyle(sheet, cell, cell, headerStyle)
	}
	row := 2
	for _, host := range result.Hosts {
		for _, p := range host.Ports {
			title, fingerprint := "", ""
			if p.WebInfo != nil {
				title = p.WebInfo.Title
				fingerprint = strings.Join(p.WebInfo.Fingerprint, ", ")
			}
			data := []interface{}{host.IP, p.Port, p.Proto, p.State, p.Service, p.Version, title, fingerprint, p.Banner}
			for j, d := range data {
				cell, _ := excelize.CoordinatesToCellName(j+1, row)
				f.SetCellValue(sheet, cell, d)
			}
			row++
		}
	}
	f.SetColWidth(sheet, "A", "I", 16)
}

func writeVulnsSheet(f *excelize.File, result *model.ScanResult, headerStyle int, sevStyles map[string]int) {
	sheet := "漏洞详情"
	f.NewSheet(sheet)
	headers := []string{"IP地址", "端口", "漏洞名称", "CVE编号", "CVSS", "风险等级", "描述", "验证结果", "修复建议", "POC文件"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
		f.SetCellStyle(sheet, cell, cell, headerStyle)
	}
	for i, v := range result.Vulns {
		row := i + 2
		data := []interface{}{v.IP, v.Port, v.VulnName, v.CVE, v.CVSS, model.SeverityLabel[v.Severity], v.Description, v.Evidence, v.Remediation, v.PocFile}
		for j, d := range data {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			f.SetCellValue(sheet, cell, d)
		}
		// 风险等级列着色
		sevCell, _ := excelize.CoordinatesToCellName(6, row)
		if st, ok := sevStyles[v.Severity]; ok {
			f.SetCellStyle(sheet, sevCell, sevCell, st)
		}
	}
	f.SetColWidth(sheet, "A", "J", 18)
	f.SetColWidth(sheet, "G", "J", 30)
}

func writeWeakCredsSheet(f *excelize.File, result *model.ScanResult, headerStyle int) {
	sheet := "弱口令"
	f.NewSheet(sheet)
	headers := []string{"IP地址", "端口", "服务", "用户名", "密码", "发现时间", "修复建议"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
		f.SetCellStyle(sheet, cell, cell, headerStyle)
	}
	for i, c := range result.WeakCreds {
		row := i + 2
		data := []interface{}{c.IP, c.Port, c.Service, c.Username, c.Password, c.FoundAt.Format("2006-01-02 15:04:05"), c.Remediation}
		for j, d := range data {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			f.SetCellValue(sheet, cell, d)
		}
	}
	f.SetColWidth(sheet, "A", "G", 18)
}

func generateHTML(result *model.ScanResult, dir string, ts string) error {
	path := filepath.Join(dir, fmt.Sprintf("report_%s.html", ts))
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sevColor := map[string]string{
		"critical": "#c00000", "high": "#ff4444", "medium": "#ff8c00", "low": "#ffd700", "info": "#4472c4",
	}

	fmt.Fprintf(f, htmlHeader, html.EscapeString(result.Target), html.EscapeString(result.StartTime.Format("2006-01-02 15:04:05")))
	fmt.Fprintf(f, `<div class="summary"><h2>扫描摘要</h2><table>`)
	fmt.Fprintf(f, `<tr><td>目标</td><td>%s</td></tr>`, html.EscapeString(result.Target))
	fmt.Fprintf(f, `<tr><td>开始时间</td><td>%s</td></tr>`, html.EscapeString(result.StartTime.Format("2006-01-02 15:04:05")))
	fmt.Fprintf(f, `<tr><td>结束时间</td><td>%s</td></tr>`, html.EscapeString(result.EndTime.Format("2006-01-02 15:04:05")))
	fmt.Fprintf(f, `<tr><td>存活主机</td><td>%d</td></tr>`, len(result.Hosts))
	fmt.Fprintf(f, `<tr><td>漏洞数量</td><td>%d</td></tr>`, len(result.Vulns))
	fmt.Fprintf(f, `<tr><td>弱口令数量</td><td>%d</td></tr>`, len(result.WeakCreds))
	fmt.Fprintf(f, `</table></div>`)

	// 漏洞表
	fmt.Fprintf(f, `<h2>漏洞详情</h2><table><tr><th>IP</th><th>端口</th><th>漏洞名称</th><th>CVE</th><th>风险等级</th><th>描述</th><th>修复建议</th><th>POC文件</th></tr>`)
	for _, v := range result.Vulns {
		clr := sevColor[v.Severity]
		fmt.Fprintf(f, `<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td style="background:%s;color:#fff">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(v.IP), v.Port, html.EscapeString(v.VulnName), html.EscapeString(v.CVE), clr, html.EscapeString(model.SeverityLabel[v.Severity]), html.EscapeString(v.Description), html.EscapeString(v.Remediation), html.EscapeString(v.PocFile))
	}
	fmt.Fprintf(f, `</table>`)

	// 弱口令表
	fmt.Fprintf(f, `<h2>弱口令</h2><table><tr><th>IP</th><th>端口</th><th>服务</th><th>用户名</th><th>密码</th><th>修复建议</th></tr>`)
	for _, c := range result.WeakCreds {
		fmt.Fprintf(f, `<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(c.IP), c.Port, html.EscapeString(c.Service), html.EscapeString(c.Username), html.EscapeString(c.Password), html.EscapeString(c.Remediation))
	}
	fmt.Fprintf(f, `</table>`)
	fmt.Fprintf(f, htmlFooter)
	return nil
}

var htmlHeader = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<title>漏洞扫描报告 - %s - %s</title>
<style>
body{font-family:Arial,sans-serif;margin:20px;background:#f5f5f5;color:#333}
h1{background:#2E4057;color:#fff;padding:15px;border-radius:4px}
h2{color:#2E4057;border-bottom:2px solid #2E4057;padding-bottom:5px}
table{border-collapse:collapse;width:100%%;margin-bottom:20px;background:#fff}
th{background:#2E4057;color:#fff;padding:8px;text-align:left}
td{border:1px solid #ddd;padding:7px}
tr:nth-child(even){background:#f9f9f9}
.summary table{width:400px}
</style></head><body>
<h1>内网漏洞扫描报告</h1>
`

var htmlFooter = `</body></html>`
