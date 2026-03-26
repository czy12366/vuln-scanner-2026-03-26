package portscan

import (
	"bufio"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
	"github.com/secscan/vuln-scanner/internal/config"
)

type PortInfo struct {
	Port     int
	Protocol string
	State    string
	Service  string
	Version  string
	Banner   string
}

type HostResult struct {
	IP        string
	Hostname  string
	OS        string
	OpenPorts []PortInfo
}

func calcGlobalLimit(concurrency int) int {
	limit := concurrency * 8
	if limit > 800 {
		limit = 800
	}
	if limit < 50 {
		limit = 50
	}
	return limit
}

func Scan(hosts []string, opts config.ScanOptions) ([]HostResult, error) {
	ports := parsePorts(opts.Ports)
	globalLimit := calcGlobalLimit(opts.Concurrency)
	color.Yellow("[*] 扫描端口数: %d | 主机数: %d | 全局并发上限: %d", len(ports), len(hosts), globalLimit)

	globalSem := make(chan struct{}, globalLimit)

	var (
		results   []HostResult
		mu        sync.Mutex
		wg        sync.WaitGroup
		hostSem   = make(chan struct{}, opts.Concurrency)
		completed atomic.Int32
	)

	for _, host := range hosts {
		wg.Add(1)
		hostSem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-hostSem }()

			hr := scanHost(h, ports, time.Duration(opts.Timeout)*time.Millisecond, globalSem)
			if len(hr.OpenPorts) > 0 {
				mu.Lock()
				results = append(results, hr)
				mu.Unlock()
				fmt.Printf("  [+] %s 开放端口: %d 个\n", h, len(hr.OpenPorts))
			}

			done := int(completed.Add(1))
			if done == len(hosts) || done%10 == 0 {
				color.Yellow("[*] 端口扫描进度: %d/%d 主机", done, len(hosts))
			}
		}(host)
	}

	wg.Wait()
	return results, nil
}

const portScanWorkers = 50

func scanHost(ip string, ports []int, timeout time.Duration, globalSem chan struct{}) HostResult {
	hr := HostResult{IP: ip}

	taskCh := make(chan int, len(ports))
	for _, p := range ports {
		taskCh <- p
	}
	close(taskCh)

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	workers := portScanWorkers
	if len(ports) < workers {
		workers = len(ports)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range taskCh {
				globalSem <- struct{}{}
				pi := probePort(ip, p, timeout)
				<-globalSem
				if pi == nil {
					continue
				}
				mu.Lock()
				hr.OpenPorts = append(hr.OpenPorts, *pi)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	sort.Slice(hr.OpenPorts, func(i, j int) bool {
		return hr.OpenPorts[i].Port < hr.OpenPorts[j].Port
	})

	if names, err := net.LookupAddr(ip); err == nil && len(names) > 0 {
		hr.Hostname = strings.TrimSuffix(names[0], ".")
	}
	hr.OS = guessOS(hr.OpenPorts)
	return hr
}

func probePort(ip string, port int, timeout time.Duration) *PortInfo {
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	pi := &PortInfo{
		Port:     port,
		Protocol: "tcp",
		State:    "open",
	}

	conn.SetDeadline(time.Now().Add(2 * time.Second))
	banner := grabBanner(conn, port)
	pi.Banner = banner
	pi.Service, pi.Version = identifyService(port, banner)
	return pi
}

var httpProbePorts = map[int]bool{
	80: true, 81: true, 82: true, 83: true, 84: true, 85: true,
	88: true, 443: true, 3000: true, 4848: true, 5601: true, 6080: true,
	7001: true, 7002: true, 8000: true, 8001: true, 8008: true, 8080: true,
	8081: true, 8082: true, 8088: true, 8090: true, 8161: true, 8443: true,
	8848: true, 8888: true, 8983: true, 9000: true, 9090: true, 9200: true,
	9443: true, 9999: true, 10000: true, 15672: true, 18080: true, 18443: true,
}

func grabBanner(conn net.Conn, port int) string {
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	switch {
	case httpProbePorts[port]:
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + conn.RemoteAddr().String() + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"))
	case port == 6379:
		_, _ = conn.Write([]byte("PING\r\n"))
	case port == 11211:
		_, _ = conn.Write([]byte("stats\r\n"))
	case port == 9200 || port == 9300:
		_, _ = conn.Write([]byte("GET / HTTP/1.0\r\nHost: target\r\n\r\n"))
	}

	buf := make([]byte, 2048)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := bufio.NewReader(conn).Read(buf)
	if err != nil || n == 0 {
		return ""
	}

	banner := strings.TrimSpace(string(buf[:n]))
	if len(banner) > 300 {
		banner = banner[:300]
	}
	return banner
}

func identifyService(port int, banner string) (service, version string) {
	service = config.ServicePortMap[port]
	if banner == "" {
		if service == "" {
			service = "unknown"
		}
		return
	}

	bl := strings.ToLower(banner)
	switch {
	case strings.Contains(bl, "ssh-"):
		service = "ssh"
		version = extractFirstLine(banner)
	case strings.Contains(bl, "220") && strings.Contains(bl, "ftp"):
		service = "ftp"
		version = extractFirstLine(banner)
	case strings.HasPrefix(bl, "220") && (strings.Contains(bl, "smtp") || strings.Contains(bl, "mail") || strings.Contains(bl, "postfix") || strings.Contains(bl, "sendmail") || strings.Contains(bl, "exchange")):
		service = "smtp"
		version = extractFirstLine(banner)
	case strings.Contains(bl, "http/"):
		if port == 443 || port == 8443 || port == 4443 || port == 9443 {
			service = "https"
		} else {
			service = "http"
		}
		for _, line := range strings.Split(banner, "\n") {
			ll := strings.ToLower(line)
			if !strings.HasPrefix(ll, "server:") {
				continue
			}
			srv := strings.TrimSpace(line[7:])
			version = srv
			sl := strings.ToLower(srv)
			switch {
			case strings.Contains(sl, "apache-coyote") || strings.Contains(sl, "tomcat"):
				service = "tomcat"
			case strings.Contains(sl, "weblogic"):
				service = "weblogic"
			case strings.Contains(sl, "jboss"):
				service = "jboss"
			case strings.Contains(sl, "jetty"):
				service = "jetty"
			case strings.Contains(sl, "nginx"):
				service = "nginx"
			case strings.Contains(sl, "apache"):
				service = "apache"
			case strings.Contains(sl, "iis") || strings.Contains(sl, "microsoft-iis"):
				service = "iis"
			case strings.Contains(sl, "lighttpd"):
				service = "lighttpd"
			case strings.Contains(sl, "openresty"):
				service = "openresty"
			}
			break
		}
		switch {
		case strings.Contains(bl, "jenkins"):
			service = "jenkins"
		case strings.Contains(bl, "kibana"):
			service = "kibana"
		case strings.Contains(bl, "grafana"):
			service = "grafana"
		case strings.Contains(bl, "prometheus"):
			service = "prometheus"
		case strings.Contains(bl, "alertmanager"):
			service = "alertmanager"
		case strings.Contains(bl, "elasticsearch") || strings.Contains(bl, "\"tagline\""):
			service = "elasticsearch"
		case strings.Contains(bl, "rabbitmq"):
			service = "rabbitmq"
		case strings.Contains(bl, "spring boot") || strings.Contains(bl, "whitelabel error"):
			service = "spring"
		case strings.Contains(bl, "spring actuator") || strings.Contains(bl, "\"_links\"") || strings.Contains(bl, "\"health\""):
			service = "spring"
		case strings.Contains(bl, "phpmyadmin"):
			service = "phpmyadmin"
		case strings.Contains(bl, "solr"):
			service = "solr"
		case strings.Contains(bl, "sonarqube"):
			service = "sonarqube"
		case strings.Contains(bl, "gitlab"):
			service = "gitlab"
		case strings.Contains(bl, "harbor"):
			service = "harbor"
		case strings.Contains(bl, "nexus repository") || strings.Contains(bl, "sonatype nexus"):
			service = "nexus"
		case strings.Contains(bl, "confluence"):
			service = "confluence"
		case strings.Contains(bl, "atlassian jira") || strings.Contains(bl, "jira"):
			service = "jira"
		case strings.Contains(bl, "nacos"):
			service = "nacos"
		case strings.Contains(bl, "minio"):
			service = "minio"
		}
	case strings.Contains(bl, "mysql") || strings.Contains(bl, "mariadb"):
		service = "mysql"
		version = extractVersion(banner)
	case strings.Contains(bl, "+pong") || (strings.HasPrefix(bl, "+") && port == 6379) || strings.Contains(bl, "-err") || strings.Contains(bl, "-noauth"):
		service = "redis"
	case strings.Contains(bl, "mongodb") || strings.Contains(bl, "ismaster"):
		service = "mongodb"
	case strings.Contains(bl, "postgresql") || strings.Contains(bl, "pg_"):
		service = "postgresql"
	case strings.Contains(bl, "smb") || strings.Contains(bl, "samba") || (port == 445 && len(banner) > 4 && banner[0] == 0):
		service = "smb"
	case strings.Contains(bl, "vnc") || strings.Contains(bl, "rfb "):
		service = "vnc"
		version = extractFirstLine(banner)
	case strings.Contains(bl, "zookeeper") || strings.Contains(bl, "zxid"):
		service = "zookeeper"
	case strings.Contains(bl, "memcached") || (strings.Contains(bl, "version") && port == 11211):
		service = "memcached"
	case strings.Contains(bl, "amqp") || strings.Contains(bl, "rabbitmq"):
		service = "rabbitmq"
	case strings.Contains(bl, "docker"):
		service = "docker"
	case strings.Contains(bl, "gitlab"):
		service = "gitlab"
	case strings.Contains(bl, "harbor"):
		service = "harbor"
	case strings.Contains(bl, "sonarqube"):
		service = "sonarqube"
	case strings.Contains(bl, "grafana"):
		service = "grafana"
	case strings.Contains(bl, "kibana"):
		service = "kibana"
	case strings.Contains(bl, "prometheus"):
		service = "prometheus"
	case strings.Contains(bl, "alertmanager"):
		service = "alertmanager"
	case strings.Contains(bl, "jenkins"):
		service = "jenkins"
	case strings.Contains(bl, "nacos"):
		service = "nacos"
	case strings.Contains(bl, "confluence"):
		service = "confluence"
	case strings.Contains(bl, "jira"):
		service = "jira"
	case port == 3389 || strings.Contains(bl, "rdp") || strings.Contains(bl, "\x03\x00"):
		service = "rdp"
	case port == 1521 || strings.Contains(bl, "oracle"):
		service = "oracle"
	case port == 1433 || strings.Contains(bl, "mssql") || strings.Contains(bl, "microsoft sql"):
		service = "mssql"
	case port == 389 || port == 636 || strings.Contains(bl, "ldap"):
		service = "ldap"
	case port == 23 || strings.Contains(bl, "telnet") || strings.Contains(bl, "login:"):
		service = "telnet"
	case port == 9042 || strings.Contains(bl, "cassandra") || strings.Contains(bl, "cql"):
		service = "cassandra"
	case port == 8086 || strings.Contains(bl, "influxdb"):
		service = "influxdb"
	case port == 2379 || port == 2380 || strings.Contains(bl, "etcdserver"):
		service = "etcd"
	case port == 8500 || strings.Contains(bl, "consul"):
		service = "consul"
	case port == 9600 || strings.Contains(bl, "logstash"):
		service = "logstash"
	case port == 5044 || strings.Contains(bl, "beats"):
		service = "beats"
	case port == 8848 || strings.Contains(bl, "nacos"):
		service = "nacos"
	case port == 8161 || port == 61616 || strings.Contains(bl, "activemq"):
		service = "activemq"
	case port == 9092 || strings.Contains(bl, "kafka"):
		service = "kafka"
	case port == 50070 || port == 50075 || strings.Contains(bl, "hadoop") || strings.Contains(bl, "namenode"):
		service = "hadoop"
	case port == 16010 || strings.Contains(bl, "hbase"):
		service = "hbase"
	case port == 10000 || strings.Contains(bl, "hive"):
		service = "hive"
	case strings.Contains(bl, "minio"):
		service = "minio"
	case strings.Contains(bl, "nexus"):
		service = "nexus"
	}

	if service == "" {
		service = "unknown"
	}
	return
}

func extractFirstLine(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0])
	}
	return s
}

func extractVersion(banner string) string {
	parts := strings.Fields(banner)
	for i, p := range parts {
		if strings.Contains(strings.ToLower(p), "ver") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	if len(banner) > 50 {
		return banner[:50]
	}
	return banner
}

func guessOS(ports []PortInfo) string {
	portSet := make(map[int]bool)
	for _, p := range ports {
		portSet[p.Port] = true
	}
	switch {
	case portSet[445] && portSet[135]:
		return "Windows"
	case portSet[22] && !portSet[445] && !portSet[135]:
		return "Linux/Unix"
	case portSet[548]:
		return "macOS"
	default:
		for _, p := range ports {
			bl := strings.ToLower(p.Banner)
			if strings.Contains(bl, "windows") {
				return "Windows"
			}
			if strings.Contains(bl, "linux") || strings.Contains(bl, "ubuntu") || strings.Contains(bl, "debian") {
				return "Linux"
			}
		}
	}
	return "Unknown"
}

func parsePorts(portsStr string) []int {
	return config.ParsePorts(portsStr)
}
