package poc

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/secscan/vuln-scanner/internal/assets"
	"github.com/secscan/vuln-scanner/internal/model"
	"gopkg.in/yaml.v3"
)

type PocTemplate struct {
	ID       string          `yaml:"id"`
	Info     NucleiInfo      `yaml:"info"`
	FilePath string          `yaml:"-"`
	Name     string          `yaml:"name"`
	Type     string          `yaml:"type"`
	Severity string          `yaml:"severity"`
	Tags     string          `yaml:"tags"`
	Request  Request         `yaml:"request"`
	Matchers []Matcher       `yaml:"matchers"`
	HTTP     []NucleiHTTP    `yaml:"http"`
	Network  []NucleiNetwork `yaml:"network"`
}

func (t *PocTemplate) GetName() string {
	if t.Info.Name != "" {
		return t.Info.Name
	}
	return t.Name
}

func (t *PocTemplate) GetSeverity() string {
	if t.Info.Severity != "" {
		return t.Info.Severity
	}
	return t.Severity
}

func (t *PocTemplate) GetTags() string {
	if t.Info.Tags != "" {
		return t.Info.Tags
	}
	return t.Tags
}

func (t *PocTemplate) IsNuclei() bool {
	return len(t.HTTP) > 0 || len(t.Network) > 0
}

func (t *PocTemplate) IsHTTP() bool {
	if t.IsNuclei() {
		return len(t.HTTP) > 0
	}
	return strings.EqualFold(t.Type, "http")
}

func (t *PocTemplate) IsTCP() bool {
	if t.IsNuclei() {
		return len(t.Network) > 0
	}
	return strings.EqualFold(t.Type, "tcp")
}

type NucleiInfo struct {
	Name        string `yaml:"name"`
	Severity    string `yaml:"severity"`
	Tags        string `yaml:"tags"`
	Description string `yaml:"description"`
}

type NucleiHTTP struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Headers           map[string]string `yaml:"headers"`
	Body              string            `yaml:"body"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Matchers          []NucleiMatcher   `yaml:"matchers"`
	Redirects         bool              `yaml:"redirects"`
}

type NucleiNetwork struct {
	Inputs            []NucleiNetworkInput `yaml:"inputs"`
	Host              []string             `yaml:"host"`
	ReadSize          int                  `yaml:"read-size"`
	Matchers          []NucleiMatcher      `yaml:"matchers"`
	MatchersCondition string               `yaml:"matchers-condition"`
}

type NucleiNetworkInput struct {
	Data string `yaml:"data"`
	Type string `yaml:"type"`
}

type NucleiMatcher struct {
	Type      string   `yaml:"type"`
	Part      string   `yaml:"part"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Status    []int    `yaml:"status"`
	Condition string   `yaml:"condition"`
	Negative  bool     `yaml:"negative"`
}

type Request struct {
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Headers map[string]string `yaml:"headers"`
	Body    string            `yaml:"body"`
	Payload string            `yaml:"payload"`
}

type Matcher struct {
	Type      string   `yaml:"type"`
	Words     []string `yaml:"words"`
	Status    int      `yaml:"status"`
	Condition string   `yaml:"condition"`
}

type targetProfile struct {
	Signals      map[string]struct{}
	Services     map[string]struct{}
	HasWeb       bool
	HasNetwork   bool
	OpenWebPorts map[int]struct{}
}

var noisyTemplateKeywords = map[string]bool{
	"": true, "http": true, "https": true, "tcp": true, "network": true, "web": true,
	"detect": true, "detection": true, "vuln": true, "exposure": true, "misconfig": true,
	"panel": true, "login": true, "default": true, "default-login": true, "file": true,
	"read": true, "write": true, "api": true, "auth": true, "unauth": true, "admin": true,
	"apache": true, "nginx": true, "iis": true, "php": true, "java": true, "jsp": true,
	"aspx": true, "html": true, "yaml": true, "yml": true, "windows": true, "linux": true,
}

var genericTemplateIndicators = []string{
	"rce", "sqli", "sql-injection", "xss", "xxe", "ssrf", "ssti", "lfi", "rfi",
	"cmd-injection", "deserialization", "template-injection", "traversal", "takeover",
}

func RunPocs(targets []model.HostResult, pocDir string, tags string, severity string, timeout int) []model.VulnResult {
	var templates []PocTemplate
	profile := buildTargetProfile(targets)

	if pocDir != "" {
		paths, err := assets.GetPocFilePaths(pocDir)
		if err != nil {
			color.Red("[!] 加载POC目录失败: %v", err)
			return nil
		}
		color.Yellow("[*] 发现外部POC文件: %d 个", len(paths))
		color.Yellow("[*] 目标服务指纹关键词: %v", sortedKeys(profile.Signals))

		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			var t PocTemplate
			if err := yaml.Unmarshal(data, &t); err != nil {
				continue
			}
			if t.ID == "" {
				continue
			}
			if tags != "" && !matchTags(t.GetTags(), tags) {
				continue
			}
			if severity != "" && !matchSeverity(t.GetSeverity(), severity) {
				continue
			}
			t.FilePath = p
			if !templateMayApplyToProfile(&t, profile) {
				continue
			}
			templates = append(templates, t)
		}
	} else {
		pocFiles, err := assets.GetPocFiles("")
		if err != nil {
			color.Red("[!] 加载POC失败: %v", err)
			return nil
		}
		for _, f := range pocFiles {
			var t PocTemplate
			if err := yaml.Unmarshal(f.Content, &t); err != nil {
				continue
			}
			if t.ID == "" {
				continue
			}
			if tags != "" && !matchTags(t.GetTags(), tags) {
				continue
			}
			if severity != "" && !matchSeverity(t.GetSeverity(), severity) {
				continue
			}
			t.FilePath = f.Name
			if !templateMayApplyToProfile(&t, profile) {
				continue
			}
			templates = append(templates, t)
		}
	}

	color.Yellow("[*] 加载POC模板: %d 个", len(templates))
	if len(templates) == 0 {
		return nil
	}

	to := time.Duration(timeout) * time.Millisecond
	type task struct {
		ip      string
		port    model.PortInfo
		tmplIdx int
	}

	const pocWorkers = 20
	taskCh := make(chan task, pocWorkers*2)

	var (
		results    []model.VulnResult
		mu         sync.Mutex
		wg         sync.WaitGroup
		totalTasks int64
	)

	for i := 0; i < pocWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tk := range taskCh {
				tmpl := &templates[tk.tmplIdx]
				result := runSinglePoc(tk.ip, tk.port, *tmpl, to)
				if result != nil {
					mu.Lock()
					results = append(results, *result)
					mu.Unlock()
					color.Red("  [!] %s:%d  %s  [%s]", tk.ip, tk.port.Port, tmpl.GetName(), strings.ToUpper(tmpl.GetSeverity()))
				}
			}
		}()
	}

	for _, host := range targets {
		for _, port := range host.Ports {
			for idx, tmpl := range templates {
				if tmpl.IsHTTP() && !httpPocMatchesPort(&tmpl, port) {
					continue
				}
				if tmpl.IsTCP() && !tcpPocMatchesPort(tmpl, port) {
					continue
				}
				taskCh <- task{ip: host.IP, port: port, tmplIdx: idx}
				totalTasks++
			}
		}
	}
	close(taskCh)

	color.Yellow("[*] 待检测任务数: %d", totalTasks)
	wg.Wait()
	return results
}

func buildTargetProfile(targets []model.HostResult) targetProfile {
	profile := targetProfile{
		Signals:      extractTargetKeywords(targets),
		Services:     make(map[string]struct{}),
		OpenWebPorts: make(map[int]struct{}),
	}
	for _, host := range targets {
		for _, port := range host.Ports {
			if port.State != "open" {
				continue
			}
			svc := strings.ToLower(strings.TrimSpace(port.Service))
			if svc != "" && svc != "unknown" {
				profile.Services[svc] = struct{}{}
				if base := strings.SplitN(svc, "/", 2)[0]; base != "" {
					profile.Services[base] = struct{}{}
				}
				profile.Signals[svc] = struct{}{}
			}
			if isWebPort(port) {
				profile.HasWeb = true
				profile.OpenWebPorts[port.Port] = struct{}{}
			} else {
				profile.HasNetwork = true
			}
		}
	}
	return profile
}

func templateMayApplyToProfile(tmpl *PocTemplate, profile targetProfile) bool {
	if tmpl.IsHTTP() && !profile.HasWeb {
		return false
	}
	if tmpl.IsTCP() && !profile.HasNetwork {
		return false
	}

	keywords := templateKeywords(tmpl)
	if len(keywords) == 0 {
		return true
	}

	hasSpecific := false
	for kw := range keywords {
		if noisyTemplateKeywords[kw] {
			continue
		}
		hasSpecific = true
		if _, ok := profile.Signals[kw]; ok {
			return true
		}
		if _, ok := profile.Services[kw]; ok {
			return true
		}
	}

	if !hasSpecific {
		return true
	}

	for kw := range keywords {
		for _, generic := range genericTemplateIndicators {
			if kw == generic {
				return true
			}
		}
	}

	return false
}

func templateKeywords(tmpl *PocTemplate) map[string]struct{} {
	texts := []string{
		strings.ToLower(tmpl.FilePath),
		strings.ToLower(tmpl.ID),
		strings.ToLower(tmpl.GetName()),
		strings.ToLower(tmpl.GetTags()),
	}
	keywords := make(map[string]struct{})
	replacer := strings.NewReplacer("/", " ", "\\", " ", "-", " ", "_", " ", ",", " ", ".", " ", ":", " ")
	for _, text := range texts {
		clean := replacer.Replace(text)
		for _, token := range strings.Fields(clean) {
			token = strings.TrimSpace(token)
			if len(token) < 3 && token != "xss" && token != "rce" && token != "xxe" {
				continue
			}
			keywords[token] = struct{}{}
		}
	}
	return keywords
}

func httpPocMatchesPort(tmpl *PocTemplate, port model.PortInfo) bool {
	if !isWebPort(port) {
		return false
	}
	if port.WebInfo != nil && fingerprintMatchesPoc(port.WebInfo, tmpl) {
		return true
	}

	keywords := templateKeywords(tmpl)
	if len(keywords) == 0 {
		return true
	}

	svc := strings.ToLower(port.Service)
	if svc != "" && svc != "unknown" {
		if _, ok := keywords[svc]; ok {
			return true
		}
		if base := strings.SplitN(svc, "/", 2)[0]; base != "" {
			if _, ok := keywords[base]; ok {
				return true
			}
		}
	}

	if port.WebInfo == nil {
		for kw := range keywords {
			for _, generic := range genericTemplateIndicators {
				if kw == generic {
					return true
				}
			}
		}
		return false
	}

	signals := make(map[string]struct{})
	addSignalText := func(text string) {
		text = strings.ToLower(text)
		for _, part := range strings.Fields(strings.NewReplacer("/", " ", "-", " ", "_", " ", ".", " ").Replace(text)) {
			if len(part) >= 3 {
				signals[part] = struct{}{}
			}
		}
	}
	addSignalText(port.WebInfo.Server)
	addSignalText(port.WebInfo.Title)
	for _, fp := range port.WebInfo.Fingerprint {
		addSignalText(fp)
	}

	for kw := range keywords {
		if noisyTemplateKeywords[kw] {
			continue
		}
		if _, ok := signals[kw]; ok {
			return true
		}
	}

	for kw := range keywords {
		for _, generic := range genericTemplateIndicators {
			if kw == generic {
				return true
			}
		}
	}
	return false
}

func fingerprintMatchesPoc(webInfo *model.WebInfo, tmpl *PocTemplate) bool {
	tags := strings.ToLower(tmpl.GetTags())
	name := strings.ToLower(tmpl.GetName())
	id := strings.ToLower(tmpl.ID)

	var fps []string
	for _, f := range webInfo.Fingerprint {
		fps = append(fps, strings.ToLower(f))
	}
	if webInfo.Server != "" {
		fps = append(fps, strings.ToLower(webInfo.Server))
	}
	if webInfo.Title != "" {
		fps = append(fps, strings.ToLower(webInfo.Title))
	}

	fingerMap := map[string][]string{
		"apache tomcat": {"tomcat"},
		"tomcat":        {"tomcat"},
		"weblogic":      {"weblogic"},
		"jenkins":       {"jenkins"},
		"spring":        {"spring", "actuator"},
		"springboot":    {"spring", "actuator"},
		"spring boot":   {"spring", "actuator"},
		"shiro":         {"shiro"},
		"jboss":         {"jboss"},
		"nginx":         {"nginx"},
		"phpmyadmin":    {"phpmyadmin"},
		"wordpress":     {"wordpress", "wp"},
		"drupal":        {"drupal"},
		"joomla":        {"joomla"},
		"elasticsearch": {"elasticsearch"},
		"kibana":        {"kibana"},
		"grafana":       {"grafana"},
		"rabbitmq":      {"rabbitmq"},
		"solr":          {"solr"},
		"sonarqube":     {"sonarqube"},
		"struts":        {"struts"},
		"fastjson":      {"fastjson"},
		"nacos":         {"nacos"},
		"docker":        {"docker"},
		"kubernetes":    {"kubernetes", "k8s"},
		"gitlab":        {"gitlab"},
		"gitea":         {"gitea"},
		"nexus":         {"nexus"},
		"harbor":        {"harbor"},
		"minio":         {"minio"},
		"prometheus":    {"prometheus"},
		"alertmanager":  {"alertmanager"},
		"consul":        {"consul"},
		"apollo":        {"apollo"},
		"zabbix":        {"zabbix"},
		"confluence":    {"confluence"},
		"jira":          {"jira"},
		"redis":         {"redis"},
		"mongodb":       {"mongodb"},
		"mysql":         {"mysql"},
	}

	for _, fp := range fps {
		for keyword, pocKeywords := range fingerMap {
			if strings.Contains(fp, keyword) {
				for _, pk := range pocKeywords {
					if strings.Contains(tags, pk) || strings.Contains(name, pk) || strings.Contains(id, pk) {
						return true
					}
				}
			}
		}
	}

	for _, gt := range genericTemplateIndicators {
		if strings.Contains(tags, gt) || strings.Contains(name, gt) || strings.Contains(id, gt) {
			return true
		}
	}

	productSpecific := []string{
		"tomcat", "weblogic", "jenkins", "spring", "shiro", "jboss",
		"phpmyadmin", "wordpress", "drupal", "joomla", "elasticsearch",
		"kibana", "grafana", "rabbitmq", "solr", "sonarqube", "struts",
		"fastjson", "nacos", "gitlab", "gitea", "nexus", "harbor", "minio",
		"prometheus", "alertmanager", "consul", "apollo", "zabbix",
		"confluence", "jira",
	}
	for _, ps := range productSpecific {
		if strings.Contains(tags, ps) || strings.Contains(name, ps) || strings.Contains(id, ps) {
			return false
		}
	}
	return true
}

func extractTargetKeywords(targets []model.HostResult) map[string]struct{} {
	kws := make(map[string]struct{})
	addFromText := func(text string) {
		text = strings.ToLower(text)
		for _, kw := range bannerKeywords {
			if strings.Contains(text, kw) {
				kws[kw] = struct{}{}
			}
		}
	}
	for _, host := range targets {
		for _, port := range host.Ports {
			if port.State != "open" {
				continue
			}
			addFromText(port.Service)
			addFromText(port.Banner)
			if port.WebInfo != nil {
				addFromText(port.WebInfo.Server)
				addFromText(port.WebInfo.Title)
				for _, fp := range port.WebInfo.Fingerprint {
					addFromText(fp)
				}
			}
		}
	}
	return kws
}

var bannerKeywords = []string{
	"ssh", "ftp", "telnet", "smtp", "rdp", "vnc", "ldap", "snmp",
	"nginx", "apache", "iis", "tomcat", "weblogic", "jboss", "jetty",
	"lighttpd", "openresty", "caddy", "glassfish",
	"mysql", "mssql", "postgresql", "mongodb", "redis", "memcached",
	"oracle", "sqlite", "cassandra", "influxdb", "couchdb",
	"rabbitmq", "activemq", "kafka", "rocketmq",
	"elasticsearch", "kibana", "solr", "hadoop", "hbase", "hive", "spark",
	"grafana", "zabbix", "prometheus", "logstash", "consul", "etcd",
	"docker", "kubernetes", "harbor", "nexus", "minio",
	"jenkins", "gitlab", "gitea", "jira", "confluence", "sonarqube",
	"spring", "shiro", "struts", "fastjson", "nacos", "dubbo", "apollo",
	"alertmanager",
	"php", "phpmyadmin", "wordpress", "drupal", "joomla", "thinkphp",
	"discuz", "dedecms", "laravel",
	"http", "https", "zookeeper",
}

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isWebPort(port model.PortInfo) bool {
	svc := strings.ToLower(port.Service)
	if strings.Contains(svc, "http") || strings.Contains(svc, "https") || strings.Contains(svc, "web") || strings.Contains(svc, "www") {
		return true
	}
	if port.WebInfo != nil {
		return true
	}
	webPorts := map[int]bool{
		80: true, 443: true, 8080: true, 8443: true, 8888: true,
		8000: true, 8008: true, 8081: true, 8090: true, 9090: true,
		9200: true, 5601: true, 4848: true, 7001: true, 8161: true,
		15672: true, 3000: true, 9000: true, 8983: true, 10000: true,
		18080: true, 18443: true, 8088: true, 8848: true, 9443: true,
		6080: true, 6443: true, 10250: true, 10255: true, 2375: true,
	}
	return webPorts[port.Port]
}

var servicePortMap = map[string][]int{
	"redis":         {6379, 16379},
	"mysql":         {3306},
	"mssql":         {1433},
	"postgresql":    {5432},
	"mongodb":       {27017, 27018},
	"ssh":           {22},
	"ftp":           {21},
	"telnet":        {23},
	"smtp":          {25, 465, 587},
	"ldap":          {389, 636},
	"rdp":           {3389},
	"vnc":           {5900},
	"memcached":     {11211},
	"elasticsearch": {9200, 9300},
	"zookeeper":     {2181},
	"kafka":         {9092},
	"rabbitmq":      {5672, 15672},
	"docker":        {2375, 2376},
	"kubernetes":    {6443},
	"weblogic":      {7001, 7002},
	"jboss":         {8080, 8443},
	"tomcat":        {8080, 8443},
	"jenkins":       {8080, 8443},
	"nacos":         {8848},
	"consul":        {8500},
	"prometheus":    {9090},
	"alertmanager":  {9093},
	"grafana":       {3000},
	"kibana":        {5601},
	"solr":          {8983},
	"minio":         {9000},
	"harbor":        {8080, 8443},
	"nexus":         {8081},
	"gitea":         {3000},
	"smb":           {445, 139},
	"snmp":          {161},
}

func tcpPocMatchesPort(tmpl PocTemplate, port model.PortInfo) bool {
	svc := strings.ToLower(port.Service)
	tags := tmpl.GetTags()

	if len(tmpl.Network) > 0 {
		for _, n := range tmpl.Network {
			for _, h := range n.Host {
				if idx := strings.LastIndex(h, ":"); idx != -1 {
					portStr := strings.Trim(h[idx+1:], "{}")
					var p int
					matched, _ := fmt.Sscanf(portStr, "%d", &p)
					if matched == 1 && p == port.Port {
						return true
					}
				}
			}
		}
	}

	skipTags := map[string]bool{
		"": true, "detect": true, "network": true, "vuln": true,
		"cve": true, "exposure": true, "misconfig": true, "unauth": true,
		"default-login": true, "intrusive": true, "fuzz": true,
	}

	for _, tag := range strings.Split(tags, ",") {
		tag = strings.TrimSpace(strings.ToLower(tag))
		if skipTags[tag] {
			continue
		}
		if svc != "" {
			if svc == tag {
				return true
			}
			if base := strings.SplitN(svc, "/", 2)[0]; base == tag {
				return true
			}
		}
		if svc == "" || svc == "unknown" {
			if ports, ok := servicePortMap[tag]; ok {
				for _, p := range ports {
					if p == port.Port {
						return true
					}
				}
			}
		}
	}
	return false
}

func runSinglePoc(ip string, port model.PortInfo, tmpl PocTemplate, timeout time.Duration) *model.VulnResult {
	if tmpl.IsNuclei() {
		if len(tmpl.HTTP) > 0 {
			return runNucleiHTTP(ip, port, tmpl, timeout)
		}
		if len(tmpl.Network) > 0 {
			return runNucleiNetwork(ip, port, tmpl, timeout)
		}
		return nil
	}

	switch strings.ToLower(tmpl.Type) {
	case "http":
		return runHTTPPoc(ip, port, tmpl, timeout)
	case "tcp":
		return runTCPPoc(ip, port, tmpl, timeout)
	default:
		return nil
	}
}

func runHTTPPoc(ip string, port model.PortInfo, tmpl PocTemplate, timeout time.Duration) *model.VulnResult {
	scheme := "http"
	if port.Port == 443 || port.Port == 8443 || strings.Contains(port.Service, "https") || port.TLS {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d%s", scheme, ip, port.Port, tmpl.Request.Path)

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequest(tmpl.Request.Method, url, strings.NewReader(tmpl.Request.Body))
	if err != nil {
		return nil
	}
	for k, v := range tmpl.Request.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*64))

	if matchResponse(resp.StatusCode, string(bodyBytes), tmpl.Matchers) {
		return &model.VulnResult{
			IP:          ip,
			Port:        port.Port,
			VulnID:      tmpl.ID,
			VulnName:    tmpl.GetName(),
			Severity:    tmpl.GetSeverity(),
			Description: fmt.Sprintf("POC验证成功: %s", url),
			Evidence:    url,
			Tags:        tmpl.GetTags(),
			PocFile:     tmpl.FilePath,
		}
	}
	return nil
}

func runTCPPoc(ip string, port model.PortInfo, tmpl PocTemplate, timeout time.Duration) *model.VulnResult {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port.Port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	payload := strings.ReplaceAll(tmpl.Request.Payload, `\r\n`, "\r\n")
	if payload != "" {
		conn.Write([]byte(payload))
	}

	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	response := string(buf[:n])

	if matchResponse(0, response, tmpl.Matchers) {
		return &model.VulnResult{
			IP:          ip,
			Port:        port.Port,
			VulnID:      tmpl.ID,
			VulnName:    tmpl.GetName(),
			Severity:    tmpl.GetSeverity(),
			Description: fmt.Sprintf("TCP POC验证成功: %s:%d", ip, port.Port),
			Evidence:    response,
			Tags:        tmpl.GetTags(),
			PocFile:     tmpl.FilePath,
		}
	}
	return nil
}

func matchResponse(statusCode int, body string, matchers []Matcher) bool {
	if len(matchers) == 0 {
		return false
	}

	// Evaluate each matcher independently, then combine results.
	// Default logic across matchers is AND (all must match).
	results := make([]bool, len(matchers))
	for i, m := range matchers {
		switch strings.ToLower(m.Type) {
		case "status":
			results[i] = statusCode == m.Status
		case "word":
			if strings.EqualFold(m.Condition, "or") {
				for _, w := range m.Words {
					if strings.Contains(body, w) {
						results[i] = true
						break
					}
				}
			} else {
				results[i] = true
				for _, w := range m.Words {
					if !strings.Contains(body, w) {
						results[i] = false
						break
					}
				}
			}
		default:
			results[i] = false
		}
	}

	// AND: all matchers must match
	for _, r := range results {
		if !r {
			return false
		}
	}
	return true
}

func matchTags(pocTags, filterTags string) bool {
	for _, ft := range strings.Split(filterTags, ",") {
		ft = strings.TrimSpace(strings.ToLower(ft))
		if ft != "" && strings.Contains(strings.ToLower(pocTags), ft) {
			return true
		}
	}
	return false
}

func matchSeverity(pocSev, filterSev string) bool {
	for _, fs := range strings.Split(filterSev, ",") {
		if strings.EqualFold(strings.TrimSpace(fs), pocSev) {
			return true
		}
	}
	return false
}

func buildBaseURL(ip string, port model.PortInfo) string {
	scheme := "http"
	if port.Port == 443 || port.Port == 8443 || strings.Contains(port.Service, "https") || port.TLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, ip, port.Port)
}

func replaceVars(s, baseURL, ip string, port int) string {
	s = strings.ReplaceAll(s, "{{BaseURL}}", baseURL)
	s = strings.ReplaceAll(s, "{{RootURL}}", baseURL)
	s = strings.ReplaceAll(s, "{{Hostname}}", fmt.Sprintf("%s:%d", ip, port))
	s = strings.ReplaceAll(s, "{{Host}}", ip)
	s = strings.ReplaceAll(s, "{{Port}}", fmt.Sprintf("%d", port))
	return s
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func matchNucleiMatchers(statusCode int, body, header string, matchers []NucleiMatcher, condition string) bool {
	if len(matchers) == 0 {
		return false
	}
	results := make([]bool, len(matchers))
	for i, m := range matchers {
		part := strings.ToLower(m.Part)
		target := body
		switch part {
		case "header":
			target = header
		case "all":
			target = header + body
		case "status":
			target = ""
		}

		switch strings.ToLower(m.Type) {
		case "status":
			for _, s := range m.Status {
				if statusCode == s {
					results[i] = true
					break
				}
			}
		case "word":
			if strings.EqualFold(m.Condition, "or") {
				for _, w := range m.Words {
					if strings.Contains(target, w) {
						results[i] = true
						break
					}
				}
			} else {
				results[i] = true
				for _, w := range m.Words {
					if !strings.Contains(target, w) {
						results[i] = false
						break
					}
				}
			}
		case "regex":
			if strings.EqualFold(m.Condition, "or") {
				for _, re := range m.Regex {
					if matchRegex(re, target) {
						results[i] = true
						break
					}
				}
			} else {
				results[i] = true
				for _, re := range m.Regex {
					if !matchRegex(re, target) {
						results[i] = false
						break
					}
				}
			}
		}

		if m.Negative {
			results[i] = !results[i]
		}
	}

	if strings.EqualFold(condition, "or") {
		for _, r := range results {
			if r {
				return true
			}
		}
		return false
	}
	for _, r := range results {
		if !r {
			return false
		}
	}
	return true
}

func matchRegex(pattern, target string) bool {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(target)
}

func isWeakMatcher(matchers []NucleiMatcher) bool {
	for _, m := range matchers {
		switch strings.ToLower(m.Type) {
		case "word", "regex":
			if !m.Negative {
				return false
			}
		}
	}
	return true
}

func runNucleiHTTP(ip string, port model.PortInfo, tmpl PocTemplate, timeout time.Duration) *model.VulnResult {
	baseURL := buildBaseURL(ip, port)
	client := newHTTPClient(timeout)

	for _, req := range tmpl.HTTP {
		for _, rawPath := range req.Path {
			path := replaceVars(rawPath, baseURL, ip, port.Port)
			body := replaceVars(req.Body, baseURL, ip, port.Port)

			httpReq, err := http.NewRequest(strings.ToUpper(req.Method), path, strings.NewReader(body))
			if err != nil {
				continue
			}
			for k, v := range req.Headers {
				httpReq.Header.Set(k, v)
			}
			if httpReq.Header.Get("User-Agent") == "" {
				httpReq.Header.Set("User-Agent", "Mozilla/5.0")
			}

			resp, err := client.Do(httpReq)
			if err != nil {
				continue
			}
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*16))
			resp.Body.Close()

			var headerBuf strings.Builder
			for k, vals := range resp.Header {
				for _, v := range vals {
					headerBuf.WriteString(k + ": " + v + "\n")
				}
			}

			if matchNucleiMatchers(resp.StatusCode, string(bodyBytes), headerBuf.String(), req.Matchers, req.MatchersCondition) {
				if isWeakMatcher(req.Matchers) && (resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302) {
					continue
				}
				return &model.VulnResult{
					IP:          ip,
					Port:        port.Port,
					VulnID:      tmpl.ID,
					VulnName:    tmpl.Info.Name,
					Severity:    tmpl.Info.Severity,
					Description: tmpl.Info.Description,
					Evidence:    path,
					Tags:        tmpl.Info.Tags,
					PocFile:     tmpl.FilePath,
				}
			}
		}
	}
	return nil
}

func runNucleiNetwork(ip string, port model.PortInfo, tmpl PocTemplate, timeout time.Duration) *model.VulnResult {
	for _, req := range tmpl.Network {
		addr := fmt.Sprintf("%s:%d", ip, port.Port)
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			continue
		}
		conn.SetDeadline(time.Now().Add(timeout))

		var response string
		for _, input := range req.Inputs {
			data := replaceVars(input.Data, "", ip, port.Port)
			data = strings.ReplaceAll(data, `\r\n`, "\r\n")
			if data != "" {
				conn.Write([]byte(data))
			}
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			response += string(buf[:n])
		}
		conn.Close()

		if response == "" {
			conn2, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				continue
			}
			conn2.SetDeadline(time.Now().Add(timeout))
			buf := make([]byte, 4096)
			n, _ := conn2.Read(buf)
			response = string(buf[:n])
			conn2.Close()
		}

		if matchNucleiMatchers(0, response, "", req.Matchers, req.MatchersCondition) {
			return &model.VulnResult{
				IP:          ip,
				Port:        port.Port,
				VulnID:      tmpl.ID,
				VulnName:    tmpl.Info.Name,
				Severity:    tmpl.Info.Severity,
				Description: tmpl.Info.Description,
				Evidence:    fmt.Sprintf("%s:%d", ip, port.Port),
				Tags:        tmpl.Info.Tags,
				PocFile:     tmpl.FilePath,
			}
		}
	}
	return nil
}
