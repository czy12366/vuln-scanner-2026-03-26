package discovery

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/secscan/vuln-scanner/internal/config"
)

func calcTCPProbeGlobalLimit(concurrency, portCount int) int {
	limit := concurrency * 4
	if limit < 64 {
		limit = 64
	}
	if limit > 512 {
		limit = 512
	}
	if portCount > 0 && limit > portCount {
		limit = portCount
	}
	if limit < 1 {
		limit = 1
	}
	return limit
}

func Discover(opts config.ScanOptions) ([]string, error) {
	hosts, err := ExpandTargets(opts.Target)
	if err != nil {
		return nil, fmt.Errorf("解析目标失败: %v", err)
	}
	color.Yellow("[*] 待探测主机数: %d", len(hosts))

	if opts.SkipPing {
		color.Yellow("[!] 跳过存活探测，使用全部目标")
		return hosts, nil
	}

	timeout := time.Duration(opts.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	scanPorts := prioritizePorts(config.ParsePorts(opts.Ports))
	probeLimit := calcTCPProbeGlobalLimit(opts.Concurrency, len(scanPorts))
	probeSem := make(chan struct{}, probeLimit)
	color.Yellow("[*] TCP 存活探测全局并发上限: %d", probeLimit)
	color.Yellow("[*] 当前使用端口连通性确认活机，不将 ICMP 结果单独作为存活依据")

	var (
		alive []string
		mu    sync.Mutex
		wg    sync.WaitGroup
		sem   = make(chan struct{}, opts.Concurrency)
	)

	for _, host := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()

			if !tcpProbe(h, timeout, scanPorts, probeSem) {
				return
			}

			mu.Lock()
			alive = append(alive, h)
			mu.Unlock()
			fmt.Printf("  [+] %s 存活\n", h)
		}(host)
	}

	wg.Wait()
	return alive, nil
}

func ExpandTargets(target string) ([]string, error) {
	return parseTargets(target)
}

const tcpProbeWorkers = 20

func tcpProbe(host string, timeout time.Duration, ports []int, globalSem chan struct{}) bool {
	if len(ports) == 0 {
		return false
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	taskCh := make(chan int, len(ports))
	for _, p := range ports {
		taskCh <- p
	}
	close(taskCh)

	found := make(chan struct{}, 1)
	var wg sync.WaitGroup

	workers := tcpProbeWorkers
	if len(ports) < workers {
		workers = len(ports)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range taskCh {
				select {
				case <-ctx.Done():
					return
				default:
				}

				select {
				case globalSem <- struct{}{}:
				case <-ctx.Done():
					return
				}

				conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), timeout)
				<-globalSem
				if err != nil {
					continue
				}

				_ = conn.Close()
				select {
				case found <- struct{}{}:
				default:
				}
				cancel()
				return
			}
		}()
	}

	go func() {
		wg.Wait()
		close(found)
	}()

	_, ok := <-found
	return ok
}

func prioritizePorts(ports []int) []int {
	top100Set := make(map[int]bool, len(config.Top100Ports))
	for _, p := range config.Top100Ports {
		top100Set[p] = true
	}

	priority := make([]int, 0, len(ports))
	rest := make([]int, 0, len(ports))
	for _, p := range ports {
		if top100Set[p] {
			priority = append(priority, p)
		} else {
			rest = append(rest, p)
		}
	}
	return append(priority, rest...)
}

func parseTargets(target string) ([]string, error) {
	var hosts []string
	target = strings.TrimSpace(target)

	if strings.Contains(target, "/") {
		return expandCIDR(target)
	}
	if strings.Contains(target, "-") {
		parts := strings.Split(target, "-")
		if len(parts) == 2 {
			baseIP := parts[0]
			endSuffix := strings.TrimSpace(parts[1])
			baseSegments := strings.Split(baseIP, ".")
			if len(baseSegments) == 4 {
				var start, end int
				fmt.Sscanf(baseSegments[3], "%d", &start)
				fmt.Sscanf(endSuffix, "%d", &end)
				prefix := strings.Join(baseSegments[:3], ".")
				for i := start; i <= end; i++ {
					hosts = append(hosts, fmt.Sprintf("%s.%d", prefix, i))
				}
				return hosts, nil
			}
		}
	}
	if strings.Contains(target, ",") {
		for _, t := range strings.Split(target, ",") {
			sub, err := parseTargets(strings.TrimSpace(t))
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, sub...)
		}
		return hosts, nil
	}
	if net.ParseIP(target) != nil {
		return []string{target}, nil
	}
	return []string{target}, nil
}

func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	// Make a copy of the IP to avoid modifying the original slice from net.ParseCIDR
	startIP := make(net.IP, len(ip))
	copy(startIP, ip)

	var hosts []string
	for ip := startIP.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		s := ip.String()
		seg := strings.Split(s, ".")
		if seg[len(seg)-1] == "0" || seg[len(seg)-1] == "255" {
			continue
		}
		hosts = append(hosts, s)
	}
	return hosts, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
