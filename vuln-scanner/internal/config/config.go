package config

import (
	"strconv"
	"strings"
)

// ScanOptions 扫描配置
type ScanOptions struct {
	// 目标
	Target string

	// 端口
	Ports string

	// 性能
	Concurrency  int
	Timeout      int // 毫秒
	BruteTimeout int // 毫秒

	// 字典
	UserDict string
	PassDict string

	// POC
	PocDir      string
	PocTags     string
	PocSeverity string

	// 模块开关
	SkipPing       bool
	SkipWeb        bool
	SkipPoc        bool
	SkipBrute      bool
	BruteProtocols string

	// 输出
	OutputDir string
	Format    string

	// 模式
	Mode string
}

// Top100Ports 常用100端口
var Top100Ports = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
	143, 161, 194, 389, 443, 445, 465, 587, 631, 993,
	995, 1080, 1194, 1433, 1521, 1723, 2181, 2375, 2376, 3000,
	3306, 3389, 3690, 4369, 4848, 5000, 5432, 5672, 5900, 5984,
	6379, 6443, 7001, 7077, 7180, 7474, 8000, 8008, 8009, 8080,
	8081, 8088, 8161, 8443, 8888, 8983, 9000, 9042, 9090, 9092,
	9200, 9300, 9418, 9999, 10000, 11211, 15672, 16379, 27017, 27018,
	28017, 50000, 50070, 50075, 61616, 502, 102, 20000, 47808, 4911,
	4840, 44818, 2404, 1911, 789, 20547, 34962, 34963, 34964, 38400,
	38589, 38971, 38472, 38473, 62900, 62911, 62924, 44000, 55000, 55003,
}

// Top1000Ports 常用1000端口
var Top1000Ports []int

func init() {
	Top1000Ports = append(Top1000Ports, Top100Ports...)
	extra := []int{
		1, 3, 4, 6, 7, 9, 13, 17, 19, 20,
		24, 26, 30, 32, 33, 37, 42, 43, 49, 70,
		79, 81, 82, 83, 84, 85, 88, 89, 90, 99,
		100, 106, 109, 113, 119, 125, 135, 136, 137, 138,
		139, 143, 146, 163, 179, 199, 211, 212, 222, 254,
		255, 256, 259, 264, 280, 301, 306, 311, 340, 366,
		406, 407, 416, 417, 425, 427, 444, 458, 464, 465,
		481, 497, 500, 512, 513, 514, 515, 524, 541, 543,
		544, 545, 548, 554, 555, 563, 593, 616, 617, 625,
		631, 636, 646, 648, 666, 667, 668, 683, 687, 691,
		700, 705, 711, 714, 720, 722, 726, 749, 765, 777,
		783, 787, 800, 801, 808, 843, 873, 880, 888, 898,
		900, 901, 902, 903, 911, 912, 981, 987, 990, 992,
		1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023,
		1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1032, 1033,
	}
	Top1000Ports = append(Top1000Ports, extra...)
	// 去重（使用新切片避免共享底层数组）
	seen := make(map[int]bool)
	uniq := make([]int, 0, len(Top1000Ports))
	for _, p := range Top1000Ports {
		if !seen[p] {
			seen[p] = true
			uniq = append(uniq, p)
		}
	}
	Top1000Ports = uniq
}

// ParsePorts 解析端口参数字符串，返回端口列表（供 portscan 和 discovery 共用）
func ParsePorts(portsStr string) []int {
	switch portsStr {
	case "top100":
		return Top100Ports
	case "top1000", "":
		return Top1000Ports
	case "all":
		ports := make([]int, 65535)
		for i := range ports {
			ports[i] = i + 1
		}
		return ports
	}
	var ports []int
	for _, part := range strings.Split(portsStr, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, _ := strconv.Atoi(bounds[0])
			end, _ := strconv.Atoi(bounds[1])
			if start < 1 {
				start = 1
			}
			if end > 65535 {
				end = 65535
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err == nil && p >= 1 && p <= 65535 {
				ports = append(ports, p)
			}
		}
	}
	return ports
}

// ServicePortMap 端口到服务的映射
var ServicePortMap = map[int]string{
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	110:   "pop3",
	111:   "rpcbind",
	135:   "msrpc",
	139:   "netbios-ssn",
	143:   "imap",
	161:   "snmp",
	389:   "ldap",
	443:   "https",
	445:   "microsoft-ds",
	502:   "modbus",
	1433:  "mssql",
	1521:  "oracle",
	2181:  "zookeeper",
	2375:  "docker",
	2376:  "docker-tls",
	3306:  "mysql",
	3389:  "rdp",
	4848:  "glassfish",
	5432:  "postgresql",
	5672:  "amqp",
	5900:  "vnc",
	5984:  "couchdb",
	6379:  "redis",
	6443:  "kubernetes",
	7001:  "weblogic",
	8080:  "http-proxy",
	8443:  "https-alt",
	8888:  "http-alt",
	8983:  "solr",
	9000:  "sonarqube",
	9042:  "cassandra",
	9200:  "elasticsearch",
	9300:  "elasticsearch-cluster",
	9418:  "git",
	11211: "memcached",
	15672: "rabbitmq-mgmt",
	27017: "mongodb",
	50070: "hadoop-namenode",
}
