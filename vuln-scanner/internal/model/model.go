package model

import "time"

// ScanResult 整体扫描结果
type ScanResult struct {
	StartTime   time.Time
	EndTime     time.Time
	Target      string
	Hosts       []HostResult
	Vulns       []VulnResult
	WeakCreds   []WeakCred
	ScanOptions map[string]string
}

// HostResult 单个主机扫描结果
type HostResult struct {
	IP       string
	Hostname string
	MAC      string
	OS       string
	Status   string // alive | down
	Ports    []PortInfo
	Risk     string // critical | high | medium | low | info
}

// PortInfo 端口信息
type PortInfo struct {
	Port    int
	Proto   string // tcp | udp
	State   string // open | closed | filtered
	Service string
	Version string
	Banner  string
	TLS     bool
	WebInfo *WebInfo
}

// WebInfo Web服务探测结果
type WebInfo struct {
	URL        string
	StatusCode int
	Title      string
	Server     string
	PoweredBy  string
	Fingerprint []string
	RedirectURL string
}

// VulnResult 漏洞检测结果
type VulnResult struct {
	IP          string
	Port        int
	VulnID      string
	VulnName    string
	Severity    string // critical | high | medium | low | info
	CVE         string
	CVSS        float64
	Description string
	Evidence    string
	Remediation string
	Tags        string
	PocFile     string    // 检测该漏洞所用的POC文件路径，便于手工验证
	FoundAt     time.Time
}

// WeakCred 弱口令结果
type WeakCred struct {
	IP          string
	Port        int
	Service     string
	Username    string
	Password    string
	FoundAt     time.Time
	Remediation string
}

// SeverityColor 严重等级颜色（用于Excel）
var SeverityColor = map[string]string{
	"critical": "C00000",
	"high":     "FF0000",
	"medium":   "FF8C00",
	"low":      "FFD700",
	"info":     "4472C4",
}

// SeverityLabel 严重等级中文标签
var SeverityLabel = map[string]string{
	"critical": "严重",
	"high":     "高危",
	"medium":   "中危",
	"low":      "低危",
	"info":     "信息",
}
