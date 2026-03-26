package webprobe

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/secscan/vuln-scanner/internal/config"
	"github.com/secscan/vuln-scanner/internal/portscan"
)

type WebResult struct {
	URL        string
	IP         string
	Port       int
	Scheme     string
	StatusCode int
	Title      string
	Server     string
	TechStack  []string
	RedirectTo string
	BodyLen    int
	Headers    map[string]string
}

var httpPorts = map[int]string{
	80: "http", 81: "http", 82: "http", 83: "http", 84: "http",
	443: "https", 4443: "https", 8443: "https", 9443: "https",
	8000: "http", 8008: "http", 8080: "http", 8081: "http", 8082: "http",
	8088: "http", 8090: "http", 8161: "http", 8888: "http", 8983: "http",
	9000: "http", 9090: "http", 9200: "http", 9999: "http", 10000: "http",
	15672: "http", 3000: "http", 4848: "https", 5000: "http", 5601: "http",
	7001: "http", 7002: "https", 8848: "http",
}

func Probe(portResults []portscan.HostResult, opts config.ScanOptions) ([]WebResult, error) {
	webConcurrency := opts.Concurrency
	if webConcurrency > 30 {
		webConcurrency = 30
	}
	if webConcurrency < 5 {
		webConcurrency = 5
	}

	var (
		results []WebResult
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, webConcurrency)
	)

	client := newHTTPClient(time.Duration(opts.Timeout) * time.Millisecond)

	for _, hr := range portResults {
		for _, port := range hr.OpenPorts {
			scheme, ok := httpPorts[port.Port]
			if !ok || scheme == "" {
				if strings.Contains(strings.ToLower(port.Service), "https") {
					scheme = "https"
				} else if strings.Contains(strings.ToLower(port.Service), "http") {
					scheme = "http"
				} else {
					continue
				}
			}

			wg.Add(1)
			sem <- struct{}{}
			go func(ip string, p portscan.PortInfo, sc string) {
				defer wg.Done()
				defer func() { <-sem }()

				wr := probeURL(client, ip, p.Port, sc)
				if wr == nil {
					return
				}

				mu.Lock()
				results = append(results, *wr)
				mu.Unlock()
				fmt.Printf("  [+] %s [%d] %s\n", wr.URL, wr.StatusCode, wr.Title)
			}(hr.IP, port, scheme)
		}
	}

	wg.Wait()
	color.Yellow("[*] Web探测完成，发现 %d 个 Web 服务", len(results))
	return results, nil
}

func probeURL(client *http.Client, ip string, port int, scheme string) *WebResult {
	url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(ip, fmt.Sprintf("%d", port)))

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")

	resp, err := client.Do(req)
	if err != nil {
		if scheme == "http" {
			return probeURL(client, ip, port, "https")
		}
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*100))

	wr := &WebResult{
		URL:        url,
		IP:         ip,
		Port:       port,
		Scheme:     scheme,
		StatusCode: resp.StatusCode,
		BodyLen:    len(body),
		Headers:    make(map[string]string),
	}

	for k, v := range resp.Header {
		wr.Headers[k] = strings.Join(v, "; ")
	}

	wr.Server = resp.Header.Get("Server")
	if loc := resp.Header.Get("Location"); loc != "" {
		wr.RedirectTo = loc
	}
	wr.Title = extractTitle(string(body))
	wr.TechStack = detectTechStack(string(body), resp.Header)

	return wr
}

func extractTitle(body string) string {
	re := regexp.MustCompile(`(?is)<title[^>]*>([^<]+)</title>`)
	matches := re.FindStringSubmatch(body)
	if len(matches) < 2 {
		return ""
	}

	title := strings.TrimSpace(matches[1])
	if len(title) > 200 {
		title = title[:200]
	}
	return title
}

type fingerprintRule struct {
	keyword string
	tech    string
}

var bodyFingerprints = []fingerprintRule{
	{"wordpress", "WordPress"},
	{"wp-content", "WordPress"},
	{"wp-includes", "WordPress"},
	{"woocommerce", "WooCommerce"},
	{"joomla", "Joomla"},
	{"drupal", "Drupal"},
	{"sites/default/files", "Drupal"},
	{"discuz", "Discuz"},
	{"dedecms", "DedeCMS"},
	{"thinkphp", "ThinkPHP"},
	{"laravel", "Laravel"},
	{"yii", "Yii"},
	{"codeigniter", "CodeIgniter"},
	{"django", "Django"},
	{"flask", "Flask"},
	{"express", "Express.js"},
	{"next.js", "Next.js"},
	{"nuxt", "Nuxt.js"},
	{"vue.js", "Vue.js"},
	{"/vue.min.js", "Vue.js"},
	{"react", "React"},
	{"angular", "Angular"},
	{"jquery", "jQuery"},
	{"bootstrap", "Bootstrap"},
	{"layui", "Layui"},
	{"element-ui", "Element UI"},
	{"ant-design", "Ant Design"},
	{"shiro", "Apache Shiro"},
	{"rememberme=deleteme", "Apache Shiro"},
	{"spring boot", "Spring Boot"},
	{"whitelabel error page", "Spring Boot"},
	{"spring actuator", "Spring Actuator"},
	{"\"_links\"", "Spring Actuator"},
	{"\"health\"", "Spring Actuator"},
	{"struts", "Apache Struts"},
	{"s2-", "Apache Struts"},
	{"fastjson", "Fastjson"},
	{"weblogic", "WebLogic"},
	{"console.portal", "WebLogic"},
	{"apache tomcat", "Apache Tomcat"},
	{"jboss", "JBoss"},
	{"wildfly", "WildFly"},
	{"glassfish", "GlassFish"},
	{"jetty", "Jetty"},
	{"phpmyadmin", "phpMyAdmin"},
	{"pma_navigation", "phpMyAdmin"},
	{"jenkins", "Jenkins"},
	{"hudson", "Jenkins"},
	{"grafana", "Grafana"},
	{"kibana", "Kibana"},
	{"elasticsearch", "Elasticsearch"},
	{"rabbitmq management", "RabbitMQ"},
	{"management ui", "RabbitMQ"},
	{"solr", "Apache Solr"},
	{"sonarqube", "SonarQube"},
	{"nexus repository", "Nexus"},
	{"sonatype nexus repository", "Nexus"},
	{"harbor", "Harbor"},
	{"minio", "MinIO"},
	{"prometheus", "Prometheus"},
	{"alertmanager", "Alertmanager"},
	{"zabbix", "Zabbix"},
	{"nacos", "Nacos"},
	{"gitlab", "GitLab"},
	{"gitea", "Gitea"},
	{"jira", "Jira"},
	{"atlassian jira", "Jira"},
	{"confluence", "Confluence"},
	{"swagger ui", "Swagger/OpenAPI"},
	{"openapi", "Swagger/OpenAPI"},
	{"knife4j", "Knife4j"},
	{"apollo config", "Apollo"},
	{"consul ui", "Consul"},
	{"kubernetes", "Kubernetes"},
	{"dashboard", "Kubernetes Dashboard"},
	{"php", "PHP"},
	{"asp.net", "ASP.NET"},
}

var serverFingerprints = []fingerprintRule{
	{"openresty", "OpenResty"},
	{"apache-coyote", "Apache Tomcat"},
	{"tomcat", "Apache Tomcat"},
	{"weblogic", "WebLogic"},
	{"jboss", "JBoss"},
	{"wildfly", "WildFly"},
	{"glassfish", "GlassFish"},
	{"jetty", "Jetty"},
	{"nginx", "Nginx"},
	{"apache", "Apache"},
	{"microsoft-iis", "IIS"},
	{"iis", "IIS"},
	{"lighttpd", "Lighttpd"},
	{"caddy", "Caddy"},
	{"gunicorn", "Gunicorn"},
	{"werkzeug", "Flask"},
	{"uvicorn", "Uvicorn"},
	{"kestrel", "ASP.NET Core"},
	{"openlitespeed", "OpenLiteSpeed"},
}

var poweredByFingerprints = []fingerprintRule{
	{"php", "PHP"},
	{"asp.net", "ASP.NET"},
	{"express", "Express.js"},
	{"next.js", "Next.js"},
	{"django", "Django"},
	{"flask", "Flask"},
	{"shiro", "Apache Shiro"},
	{"servlet", "Java"},
}

func detectTechStack(body string, headers http.Header) []string {
	var techs []string
	bodyLower := strings.ToLower(body)

	addTech := func(tech string) {
		if tech == "" || contains(techs, tech) {
			return
		}
		techs = append(techs, tech)
	}

	addByRules := func(source string, rules []fingerprintRule) {
		for _, rule := range rules {
			if strings.Contains(source, rule.keyword) {
				addTech(rule.tech)
			}
		}
	}

	addByRules(bodyLower, bodyFingerprints)
	addByRules(strings.ToLower(headers.Get("Server")), serverFingerprints)
	addByRules(strings.ToLower(headers.Get("X-Powered-By")), poweredByFingerprints)

	if v := strings.ToLower(headers.Get("X-Generator")); v != "" {
		addByRules(v, bodyFingerprints)
		if strings.Contains(v, "wordpress") {
			addTech("WordPress")
		}
		if strings.Contains(v, "drupal") {
			addTech("Drupal")
		}
	}

	if v := strings.ToLower(headers.Get("X-Application-Context")); v != "" {
		addTech("Spring Boot")
		if strings.Contains(v, "application") {
			addTech("Java")
		}
	}

	if v := strings.ToLower(headers.Get("X-Jenkins")); v != "" {
		addTech("Jenkins")
	}
	if v := strings.ToLower(headers.Get("X-Gitlab-Meta")); v != "" {
		addTech("GitLab")
	}
	if v := strings.ToLower(headers.Get("X-Confluence-Request-Time")); v != "" {
		addTech("Confluence")
	}
	if v := strings.ToLower(headers.Get("X-Ausername")); v != "" {
		addTech("Jira")
	}
	if v := strings.ToLower(headers.Get("Kbn-Name")); v != "" {
		addTech("Kibana")
	}
	if v := strings.ToLower(headers.Get("X-Kubernetes-Pf-Flowschema-Uid")); v != "" {
		addTech("Kubernetes")
	}
	if v := strings.ToLower(headers.Get("X-Envoy-Upstream-Service-Time")); v != "" {
		addTech("Envoy")
	}

	cookie := strings.ToLower(headers.Get("Set-Cookie"))
	if strings.Contains(cookie, "jsessionid") {
		addTech("Java")
	}
	if strings.Contains(cookie, "rememberme") {
		addTech("Apache Shiro")
	}
	if strings.Contains(cookie, "phpmyadmin") {
		addTech("phpMyAdmin")
	}
	if strings.Contains(cookie, "_gitlab_session") {
		addTech("GitLab")
	}
	if strings.Contains(cookie, "grafana_session") {
		addTech("Grafana")
	}
	if strings.Contains(cookie, "rememberme") {
		addTech("Apache Shiro")
	}

	location := strings.ToLower(headers.Get("Location"))
	switch {
	case strings.Contains(location, "/ui/login"):
		addTech("Nacos")
	case strings.Contains(location, "/users/sign_in"):
		addTech("GitLab")
	case strings.Contains(location, "/login.action"):
		addTech("Confluence")
	case strings.Contains(location, "/login.jsp"):
		addTech("Java")
	}

	contentType := strings.ToLower(headers.Get("Content-Type"))
	if strings.Contains(contentType, "application/json") {
		if strings.Contains(bodyLower, "\"cluster_name\"") || strings.Contains(bodyLower, "\"tagline\"") {
			addTech("Elasticsearch")
		}
		if strings.Contains(bodyLower, "\"_links\"") && strings.Contains(bodyLower, "\"health\"") {
			addTech("Spring Actuator")
			addTech("Spring Boot")
		}
		if strings.Contains(bodyLower, "\"name\":\"prometheus\"") || strings.Contains(bodyLower, "prometheus build info") {
			addTech("Prometheus")
		}
	}

	return techs
}

func contains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
