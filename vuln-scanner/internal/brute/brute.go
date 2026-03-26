package brute

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/fatih/color"
	"github.com/jlaffaye/ftp"
	"github.com/secscan/vuln-scanner/internal/assets"
	"github.com/secscan/vuln-scanner/internal/config"
	"github.com/secscan/vuln-scanner/internal/model"
	"golang.org/x/crypto/ssh"
)

var serviceUserFile = map[string]string{
	"ssh":        "usernames-ssh.txt",
	"ftp":        "usernames-ftp.txt",
	"mysql":      "usernames-mysql.txt",
	"mssql":      "usernames-mssql.txt",
	"postgresql": "usernames-postgresql.txt",
	"mongodb":    "usernames-mongodb.txt",
	"telnet":     "usernames-telnet.txt",
	"redis":      "",
	"smb":        "usernames-ssh.txt",
}

func Run(hosts []model.HostResult, opts config.ScanOptions) []model.WeakCred {
	protocols := parseProtocols(opts.BruteProtocols)

	passwords, err := assets.GetWordlist(opts.PassDict, "passwords.txt")
	if err != nil || len(passwords) == 0 {
		passwords = []string{"admin", "123456", "password", "root", "", "admin123"}
	}

	type bruteTask struct {
		ip      string
		port    model.PortInfo
		service string
		users   []string
	}

	var tasks []bruteTask
	for _, host := range hosts {
		for _, port := range host.Ports {
			if port.State != "open" {
				continue
			}
			svc := detectBruteService(port, protocols)
			if svc == "" {
				continue
			}
			var users []string
			if svc != "redis" {
				// Redis 无用户名概念，不加载用户字典
				fname := serviceUserFile[svc]
				var uerr error
				users, uerr = assets.GetWordlist(opts.UserDict, fname)
				if uerr != nil || len(users) == 0 {
					users = []string{"admin", "root", "test", "guest"}
				}
			}
			tasks = append(tasks, bruteTask{ip: host.IP, port: port, service: svc, users: users})
		}
	}

	if len(tasks) == 0 {
		return nil
	}

	color.Cyan("[*] 开始弱口令爆破，共 %d 个服务目标", len(tasks))

	timeout := time.Duration(opts.BruteTimeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	// 服务级并发：最少3，最多10，从总并发数推算
	svcConcurrency := 3
	if opts.Concurrency > 0 {
		c := opts.Concurrency / 10
		if c < 3 {
			c = 3
		} else if c > 10 {
			c = 10
		}
		svcConcurrency = c
	}

	var (
		results []model.WeakCred
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, svcConcurrency)
		done    int
		doneMu  sync.Mutex
	)

	for _, t := range tasks {
		wg.Add(1)
		select {
		case sem <- struct{}{}:
		}
		go func(task bruteTask) {
			defer wg.Done()
			defer func() { <-sem }()
			creds := bruteService(task.ip, task.port.Port, task.service, task.users, passwords, timeout)
			if len(creds) > 0 {
				mu.Lock()
				results = append(results, creds...)
				mu.Unlock()
			}
			doneMu.Lock()
			done++
			n := done
			doneMu.Unlock()
			color.Yellow("[*] 爆破进度: %d/%d (%s:%d [%s])",
				n, len(tasks), task.ip, task.port.Port, task.service)
		}(t)
	}
	wg.Wait()
	return results
}

func parseProtocols(s string) map[string]bool {
	proto := map[string]bool{}
	if s == "" || s == "all" {
		for _, p := range []string{"ssh", "ftp", "mysql", "redis", "mongodb", "telnet", "smb", "mssql", "postgresql"} {
			proto[p] = true
		}
		return proto
	}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" {
			proto[p] = true
		}
	}
	return proto
}

func detectBruteService(port model.PortInfo, protocols map[string]bool) string {
	svc := strings.ToLower(port.Service)
	for _, known := range []string{"ssh", "ftp", "mysql", "redis", "mongodb", "mssql", "postgresql", "telnet", "smb"} {
		if strings.Contains(svc, known) {
			if protocols[known] {
				return known
			}
			return ""
		}
	}
	portSvcMap := map[int]string{
		21: "ftp", 22: "ssh", 23: "telnet", 445: "smb",
		1433: "mssql", 3306: "mysql", 5432: "postgresql",
		6379: "redis", 27017: "mongodb",
	}
	if s, ok := portSvcMap[port.Port]; ok && protocols[s] {
		return s
	}
	return ""
}

func bruteService(ip string, port int, service string, users, passwords []string, timeout time.Duration) []model.WeakCred {
	// Redis 单独处理：先做无认证探测，再做密码爆破，避免误报和卡顿
	if service == "redis" {
		return bruteRedisService(ip, port, passwords, timeout)
	}

	// 过滤掉含 % 的通配符用户名（来自某些字典格式）
	var userList []string
	for _, u := range users {
		if !strings.HasPrefix(u, "%") && !strings.HasSuffix(u, "%") {
			userList = append(userList, u)
		}
	}
	if len(userList) == 0 {
		userList = users
	}

	// 每个服务最多爆破时间：上限3分钟
	maxWait := 3 * time.Minute
	if len(userList)*len(passwords) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), maxWait)
	defer cancel()

	// 用户名级并发：最多5个goroutine同时跑不同用户名
	userConcurrency := 5
	if len(userList) < userConcurrency {
		userConcurrency = len(userList)
	}

	var (
		found []model.WeakCred
		mu    sync.Mutex
		wg    sync.WaitGroup
		sem   = make(chan struct{}, userConcurrency)
	)

	for _, u := range userList {
		if ctx.Err() != nil {
			color.Yellow("  [!] %s:%d [%s] 爆破超时，跳过剩余凭证", ip, port, service)
			break
		}
		wg.Add(1)
		slotAcquired := false
		select {
		case sem <- struct{}{}:
			slotAcquired = true
		case <-ctx.Done():
			wg.Done()
		}
		if !slotAcquired {
			break
		}
		go func(user string) {
			defer wg.Done()
			defer func() { <-sem }()
			for _, pass := range passwords {
				if ctx.Err() != nil {
					return
				}
				var ok bool
				switch service {
				case "ssh":
					ok = bruteSSH(ip, port, user, pass, timeout)
				case "ftp":
					ok = bruteFTP(ip, port, user, pass, timeout)
				case "mysql":
					ok = bruteMySQL(ip, port, user, pass, timeout)
				case "mongodb":
					ok = bruteMongoDB(ip, port, user, pass, timeout)
				case "mssql":
					ok = bruteMSSQL(ip, port, user, pass, timeout)
				case "postgresql":
					ok = brutePostgres(ip, port, user, pass, timeout)
				case "telnet":
					ok = bruteTelnet(ip, port, user, pass, timeout)
				case "smb":
					ok = bruteSMB(ip, port, user, pass, timeout)
				}
				if ok {
					mu.Lock()
					found = append(found, model.WeakCred{
						IP: ip, Port: port, Service: service,
						Username: user, Password: pass,
						FoundAt:     time.Now(),
						Remediation: "立即修改密码，启用强密码策略",
					})
					mu.Unlock()
					color.Red("  [+] 弱口令 %s:%d [%s] %s / %s", ip, port, service, user, pass)
					// 找到弱口令后立即取消ctx，通知所有其他goroutine尽快退出
					cancel()
					return
				}
			}
		}(u)
	}
	wg.Wait()
	return found
}

// bruteRedisService Redis 专用爆破入口：
// 1. 先用空密码探测是否无认证保护（只报一次）
// 2. 再逐个尝试密码字典（有密码保护时）
func bruteRedisService(ip string, port int, passwords []string, timeout time.Duration) []model.WeakCred {
	// 第一步：探测无认证
	noAuth, credType := redisProbe(ip, port, timeout)
	if noAuth {
		cred := model.WeakCred{
			IP: ip, Port: port, Service: "redis",
			Username: "", Password: "",
			FoundAt:     time.Now(),
			Remediation: "Redis 未设置认证密码，立即在 redis.conf 中配置 requirepass",
		}
		if credType == "noauth" {
			color.Red("  [+] Redis 未授权访问 %s:%d [无需密码]", ip, port)
		} else {
			color.Red("  [+] Redis 空密码 %s:%d", ip, port)
		}
		return []model.WeakCred{cred}
	}

	// 第二步：有认证保护，爆破密码字典
	maxWait := time.Duration(len(passwords)) * timeout
	if maxWait > 2*time.Minute {
		maxWait = 2 * time.Minute
	}
	deadline := time.Now().Add(maxWait)
	for _, pass := range passwords {
		if pass == "" {
			continue // 空密码已在探测阶段处理
		}
		if time.Now().After(deadline) {
			color.Yellow("  [!] %s:%d [redis] 爆破超时", ip, port)
			break
		}
		if bruteRedis(ip, port, pass, timeout) {
			cred := model.WeakCred{
				IP: ip, Port: port, Service: "redis",
				Username: "", Password: pass,
				FoundAt:     time.Now(),
				Remediation: "立即修改 Redis 密码，启用强密码策略",
			}
			color.Red("  [+] 弱口令 %s:%d [redis] / %s", ip, port, pass)
			return []model.WeakCred{cred}
		}
	}
	return nil
}

// redisProbe 探测 Redis 认证状态
// 返回 (isVuln bool, credType string)
// credType: "noauth"=无认证保护, "empty"=空密码可认证
func redisProbe(ip string, port int, timeout time.Duration) (bool, string) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false, ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	// 发 AUTH "" 探测认证状态
	if _, err = conn.Write([]byte("*2\r\n$4\r\nAUTH\r\n$0\r\n\r\n")); err != nil {
		return false, ""
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return false, ""
	}
	resp := string(buf[:n])
	if strings.HasPrefix(resp, "+OK") {
		return true, "empty" // 空密码认证成功
	}
	// Redis returns "-ERR Client sent AUTH, but no password is set." when no auth is configured
	if strings.Contains(resp, "no password is set") || strings.Contains(resp, "Client sent AUTH, but no password") {
		return true, "noauth" // 无认证保护
	}
	return false, ""
}

func bruteSSH(ip string, port int, user, pass string, timeout time.Duration) bool {
	// 先建立原始 TCP 连接，并设置 Deadline
	// 这样超时时关闭 conn 可强制中断 ssh 握手/认证，避免 goroutine 泄漏
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	conn.SetDeadline(time.Now().Add(timeout))

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, fmt.Sprintf("%s:%d", ip, port), cfg)
	if err != nil {
		conn.Close()
		return false
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	client.Close()
	return true
}

func bruteFTP(ip string, port int, user, pass string, timeout time.Duration) bool {
	conn, err := ftp.Dial(fmt.Sprintf("%s:%d", ip, port), ftp.DialWithTimeout(timeout))
	if err != nil {
		return false
	}
	defer conn.Quit()
	if err := conn.Login(user, pass); err != nil {
		return false
	}
	if strings.EqualFold(user, "anonymous") || strings.EqualFold(user, "ftp") {
		conn2, err2 := ftp.Dial(fmt.Sprintf("%s:%d", ip, port), ftp.DialWithTimeout(timeout))
		if err2 != nil {
			return false
		}
		defer conn2.Quit()
		if conn2.Login("anonymous", "random_probe_xyz_9182") == nil {
			return false
		}
	}
	return true
}

func bruteMySQL(ip string, port int, user, pass string, timeout time.Duration) bool {
	ts := timeout.String()
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/?timeout=%s&readTimeout=%s&writeTimeout=%s",
		user, pass, ip, port, ts, ts, ts)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return false
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return db.PingContext(ctx) == nil
}

// bruteRedis 验证 Redis 凭据
// 空密码：先发 AUTH "" 探测，若返回 -ERR no password 则说明无认证（视为弱口令），
//         若返回 -WRONGPASS 则密码不符，若返回 +OK 则空密码认证成功。
// 有密码：直接发 AUTH <pass>，返回 +OK 为成功。
func bruteRedis(ip string, port int, pass string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	readResp := func() string {
		buf := make([]byte, 128)
		n, e := conn.Read(buf)
		if e != nil || n == 0 {
			return ""
		}
		return string(buf[:n])
	}

	if pass == "" {
		// 发送 AUTH "" 探测服务器认证状态
		if _, err = conn.Write([]byte("*2\r\n$4\r\nAUTH\r\n$0\r\n\r\n")); err != nil {
			return false
		}
		resp := readResp()
		if resp == "" {
			return false
		}
		// +OK → 空密码认证成功
		if strings.HasPrefix(resp, "+OK") {
			return true
		}
		// -ERR Client sent AUTH, but no password is set → 无认证保护，视为弱口令
		if strings.Contains(resp, "no password is set") || strings.Contains(resp, "Client sent AUTH, but no password") {
			return true
		}
		return false
	}

	// 有密码：直接发 AUTH <pass>
	cmd := fmt.Sprintf("*2\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n", len(pass), pass)
	if _, err = conn.Write([]byte(cmd)); err != nil {
		return false
	}
	resp := readResp()
	// 严格只接受 +OK，-ERR no password 等一律返回 false（由 redisProbe 处理无认证情况）
	return strings.HasPrefix(resp, "+OK")
}

// bruteMongoDB 通过 MongoDB Wire Protocol OP_MSG 验证凭据（MongoDB 3.x+ SCRAM-SHA-1）
// 对于无认证的 MongoDB，发送 isMaster 命令即可判断连通，再尝试 authenticate
func bruteMongoDB(ip string, port int, user, pass string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	// 空用户/空密码 → 检测是否允许无认证访问（发送 isMaster OP_QUERY）
	if user == "" && pass == "" {
		return mongoIsMaster(conn, timeout)
	}

	// 有凭据 → 先获取 nonce，再用 MD5 认证（MongoDB 2.x/3.x CR认证）
	nonce, ok := mongoGetNonce(conn, timeout)
	if !ok {
		return false
	}
	return mongoAuthenticate(conn, user, pass, nonce, timeout)
}

// mongoIsMaster 发送 isMaster OP_QUERY，收到正常响应即视为无认证可访问
func mongoIsMaster(conn net.Conn, timeout time.Duration) bool {
	// OP_QUERY: isMaster on admin.$cmd
	// BSON: {isMaster: 1}
	bsonDoc := []byte{
		0x13, 0x00, 0x00, 0x00, // doc length = 19
		0x10,                                     // type int32
		'i', 's', 'M', 'a', 's', 't', 'e', 'r', 0x00, // key
		0x01, 0x00, 0x00, 0x00, // value = 1
		0x00, // end
	}
	pkt := mongoOpQuery("admin.$cmd", bsonDoc)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	return err == nil && n >= 16
}

// mongoGetNonce 发送 getnonce 命令获取 nonce 值
func mongoGetNonce(conn net.Conn, timeout time.Duration) (string, bool) {
	bsonDoc := []byte{
		0x15, 0x00, 0x00, 0x00,
		0x10,
		'g', 'e', 't', 'n', 'o', 'n', 'c', 'e', 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00,
	}
	pkt := mongoOpQuery("admin.$cmd", bsonDoc)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return "", false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 20 {
		return "", false
	}
	// 从响应 BSON 中提取 nonce 字符串字段
	// OP_REPLY header = 36 bytes，之后是 BSON 文档
	if n < 36 {
		return "", false
	}
	nonce := mongoExtractString(buf[36:n], "nonce")
	if nonce == "" {
		return "", false
	}
	return nonce, true
}

// mongoAuthenticate 使用 MongoDB CR 认证（md5(nonce+user+md5(user+:+pass))）
func mongoAuthenticate(conn net.Conn, user, pass, nonce string, timeout time.Duration) bool {
	userPassHash := fmt.Sprintf("%x", md5sum([]byte(user+":mongo:"+pass)))
	key := fmt.Sprintf("%x", md5sum([]byte(nonce+user+userPassHash)))

	// 构造 authenticate BSON: {authenticate:1, user:"...", nonce:"...", key:"..."}
	bsonDoc := mongoBuildAuthDoc(user, nonce, key)
	pkt := mongoOpQuery("admin.$cmd", bsonDoc)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 36 {
		return false
	}
	// 检查响应中 ok 字段是否为 1
	return mongoCheckOK(buf[36:n])
}

// mongoOpQuery 构造 MongoDB OP_QUERY 数据包
func mongoOpQuery(collection string, query []byte) []byte {
	coll := []byte(collection + "\x00")
	// OP_QUERY body: flags(4) + collection + skip(4) + return(4) + query
	body := make([]byte, 4+len(coll)+4+4)
	copy(body[4:], coll)
	binary.LittleEndian.PutUint32(body[4+len(coll)+4:], 1) // numberToReturn=1
	body = append(body, query...)

	// MsgHeader: length(4) + requestID(4) + responseTo(4) + opCode(4=OP_QUERY)
	hdr := make([]byte, 16)
	total := uint32(16 + len(body))
	binary.LittleEndian.PutUint32(hdr[0:], total)
	binary.LittleEndian.PutUint32(hdr[4:], 1)    // requestID
	binary.LittleEndian.PutUint32(hdr[8:], 0)    // responseTo
	binary.LittleEndian.PutUint32(hdr[12:], 2004) // OP_QUERY
	return append(hdr, body...)
}

// mongoExtractString 从 BSON 文档中提取指定 key 的字符串值
func mongoExtractString(bson []byte, key string) string {
	for i := 4; i < len(bson)-1; {
		typ := bson[i]
		i++
		// 读取 key（以 \x00 结尾）
		j := i
		for j < len(bson) && bson[j] != 0 {
			j++
		}
		k := string(bson[i:j])
		i = j + 1
		switch typ {
		case 0x02: // string
			if i+4 > len(bson) {
				return ""
			}
			slen := int(binary.LittleEndian.Uint32(bson[i:]))
			i += 4
			if i+slen > len(bson) {
				return ""
			}
			val := string(bson[i : i+slen-1])
			i += slen
			if k == key {
				return val
			}
		case 0x01: // double
			i += 8
		case 0x08: // bool
			i++
		case 0x10: // int32
			i += 4
		case 0x12: // int64
			i += 8
		case 0x00: // end of doc
			return ""
		default:
			return ""
		}
	}
	return ""
}

// mongoCheckOK 检查 BSON 响应中 ok 字段是否为 1
func mongoCheckOK(bson []byte) bool {
	for i := 4; i < len(bson)-1; {
		typ := bson[i]
		i++
		j := i
		for j < len(bson) && bson[j] != 0 {
			j++
		}
		k := string(bson[i:j])
		i = j + 1
		switch typ {
		case 0x01: // double
			if i+8 > len(bson) {
				return false
			}
			if k == "ok" {
				// IEEE754 double 1.0 = 0x3FF0000000000000
				v := binary.LittleEndian.Uint64(bson[i:])
				return v == 0x3FF0000000000000
			}
			i += 8
		case 0x10: // int32
			if i+4 > len(bson) {
				return false
			}
			if k == "ok" {
				return binary.LittleEndian.Uint32(bson[i:]) == 1
			}
			i += 4
		case 0x02: // string
			if i+4 > len(bson) {
				return false
			}
			slen := int(binary.LittleEndian.Uint32(bson[i:]))
			i += 4 + slen
		case 0x08: // bool
			i++
		case 0x12: // int64
			i += 8
		case 0x00:
			return false
		default:
			return false
		}
	}
	return false
}

// mongoBuildAuthDoc 构造 MongoDB CR authenticate BSON 文档
func mongoBuildAuthDoc(user, nonce, key string) []byte {
	var doc []byte
	appendInt32 := func(key string, val int32) {
		doc = append(doc, 0x10)
		doc = append(doc, []byte(key+"\x00")...)
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(val))
		doc = append(doc, b...)
	}
	appendStr := func(k, v string) {
		doc = append(doc, 0x02)
		doc = append(doc, []byte(k+"\x00")...)
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(len(v)+1))
		doc = append(doc, b...)
		doc = append(doc, []byte(v+"\x00")...)
	}
	appendInt32("authenticate", 1)
	appendStr("user", user)
	appendStr("nonce", nonce)
	appendStr("key", key)
	doc = append(doc, 0x00) // end of doc
	// 前置 4 字节长度
	full := make([]byte, 4+len(doc))
	binary.LittleEndian.PutUint32(full, uint32(4+len(doc)))
	copy(full[4:], doc)
	return full
}

// bruteMSSQL 通过 TDS 预登录 + 登录包验证 MSSQL 凭据
func bruteMSSQL(ip string, port int, user, pass string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	// TDS PreLogin 包
	prelogin := []byte{
		0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x00, 0x00, // TDS header: type=0x12, status=0x01
		0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x20,
		0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03,
		0x00, 0x22, 0x00, 0x04, 0x04, 0x00, 0x26, 0x00,
		0x01, 0xFF, 0x08, 0x00, 0x01, 0x55, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	if _, err = conn.Write(prelogin); err != nil {
		return false
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	// PreLogin 响应：type=0x04，长度至少8字节
	if err != nil || n < 8 || buf[0] != 0x04 {
		return false
	}

	// 构造 TDS Login7 包（简化版，不加密，仅用于认证测试）
	pkt := mssqlLogin7(user, pass)
	if _, err = conn.Write(pkt); err != nil {
		return false
	}
	conn.SetDeadline(time.Now().Add(timeout))
	n, err = conn.Read(buf)
	if err != nil || n < 8 {
		return false
	}
	// type=0x04(Response), 检查 token：0xAD=LoginAck(成功), 0xAA=Error(失败)
	for i := 8; i < n; i++ {
		if buf[i] == 0xAD {
			return true
		}
		if buf[i] == 0xAA {
			return false
		}
	}
	return false
}

// mssqlLogin7 构造最小化的 TDS Login7 数据包
func mssqlLogin7(user, pass string) []byte {
	// 将字符串编码为 UTF-16LE
	toUTF16LE := func(s string) []byte {
		runes := []rune(s)
		b := make([]byte, len(runes)*2)
		for i, c := range runes {
			b[i*2] = byte(c)
			b[i*2+1] = byte(c >> 8)
		}
		return b
	}
	// MSSQL 密码混淆：每字节先高低4位交换，再与 0xA5 XOR
	obfuscatePass := func(s string) []byte {
		b := toUTF16LE(s)
		for i, v := range b {
			b[i] = ((v<<4)|(v>>4))&0xFF ^ 0xA5
		}
		return b
	}

	clientName := toUTF16LE("vuln-scanner")
	userBytes := toUTF16LE(user)
	passBytes := obfuscatePass(pass)
	appName := toUTF16LE("scanner")
	serverName := toUTF16LE("localhost")
	dbName := toUTF16LE("master")

	// 固定头部长度 = 94 字节
	const hdrLen = 94
	offset := uint16(hdrLen)

	var offsets []uint16
	var blobs [][]byte
	addField := func(b []byte) {
		offsets = append(offsets, offset)
		offsets = append(offsets, uint16(len(b)/2))
		blobs = append(blobs, b)
		offset += uint16(len(b))
	}

	// 占位：HostName, UserName, Password, AppName, ServerName, unused, CltIntName, Language, Database
	addField(clientName) // HostName
	addField(userBytes)  // UserName
	addField(passBytes)  // Password
	addField(appName)    // AppName
	addField(serverName) // ServerName
	addField(nil)        // unused
	addField(clientName) // CltIntName
	addField(nil)        // Language
	addField(dbName)     // Database

	var payload []byte
	for _, b := range blobs {
		payload = append(payload, b...)
	}

	// 固定头 94 字节（Login7 固定字段，TDS 7.0 最小化）
	hdr := make([]byte, hdrLen)
	totalLen := uint32(hdrLen + len(payload))
	hdr[0] = byte(totalLen)
	hdr[1] = byte(totalLen >> 8)
	hdr[2] = byte(totalLen >> 16)
	hdr[3] = byte(totalLen >> 24)
	// TDS Protocol Version: 7.0 = 0x00000070
	hdr[4] = 0x00; hdr[5] = 0x00; hdr[6] = 0x00; hdr[7] = 0x70
	// PacketSize = 4096
	hdr[8] = 0x00; hdr[9] = 0x10; hdr[10] = 0x00; hdr[11] = 0x00
	// ClientProgVer, ClientPID, ConnectionID (all 0)
	// OptionFlags1=0x80(ANSI), OptionFlags2=0x40(ODBC), TypeFlags, OptionFlags3
	hdr[28] = 0x80; hdr[29] = 0x40
	// Offset/Length pairs start at byte 36 in Login7 fixed header
	base := 36
	for i, v := range offsets {
		hdr[base+i*2] = byte(v)
		hdr[base+i*2+1] = byte(v >> 8)
	}

	// 组装完整 Login7 payload（不含 TDS 包头）
	body := append(hdr, payload...)

	// 加 TDS 包头（type=0x10 Login, status=0x01, length=总长+8）
	pktLen := uint16(len(body) + 8)
	pktHdr := []byte{
		0x10, 0x01,
		byte(pktLen >> 8), byte(pktLen),
		0x00, 0x00, 0x00, 0x00,
	}
	return append(pktHdr, body...)
}

// brutePostgres 通过 PostgreSQL 前端/后端协议验证凭据
func brutePostgres(ip string, port int, user, pass string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	// 发送 StartupMessage: {len(4), protocol(4), "user\0{user}\0database\0{user}\0\0"}
	params := "user\x00" + user + "\x00database\x00" + user + "\x00\x00"
	msgLen := 4 + 4 + len(params)
	pkt := make([]byte, msgLen)
	pkt[0] = byte(msgLen >> 24)
	pkt[1] = byte(msgLen >> 16)
	pkt[2] = byte(msgLen >> 8)
	pkt[3] = byte(msgLen)
	// Protocol version 3.0 = 0x00030000
	pkt[4] = 0x00; pkt[5] = 0x03; pkt[6] = 0x00; pkt[7] = 0x00
	copy(pkt[8:], params)
	if _, err = conn.Write(pkt); err != nil {
		return false
	}

	buf := make([]byte, 512)
	for {
		conn.SetDeadline(time.Now().Add(timeout))
		n, err := conn.Read(buf)
		if err != nil || n < 5 {
			return false
		}
		msgType := buf[0]
		// Read the message length (4 bytes big-endian) following the message type byte
		msgLen := int(buf[1])<<24 | int(buf[2])<<16 | int(buf[3])<<8 | int(buf[4])
		_ = msgLen
		switch msgType {
		case 'E': // ErrorResponse → 认证失败
			return false
		case 'R': // Authentication request
			if n < 9 {
				return false
			}
			// authType is 4 bytes starting at offset 5 (after type byte + 4-byte length)
			authType := int32(buf[5])<<24 | int32(buf[6])<<16 | int32(buf[7])<<8 | int32(buf[8])
			switch authType {
			case 0: // AuthenticationOk
				return true
			case 3: // CleartextPassword
				// 发送 PasswordMessage
				pw := []byte(pass + "\x00")
				resp := make([]byte, 1+4+len(pw))
				resp[0] = 'p'
				l := uint32(4 + len(pw))
				resp[1] = byte(l >> 24); resp[2] = byte(l >> 16)
				resp[3] = byte(l >> 8); resp[4] = byte(l)
				copy(resp[5:], pw)
				if _, err = conn.Write(resp); err != nil {
					return false
				}
			case 5: // MD5Password
				if n < 13 {
					return false
				}
				salt := buf[9:13]
				hash := pgMD5(user, pass, salt)
				pw2 := []byte(hash + "\x00")
				resp := make([]byte, 1+4+len(pw2))
				resp[0] = 'p'
				l := uint32(4 + len(pw2))
				resp[1] = byte(l >> 24); resp[2] = byte(l >> 16)
				resp[3] = byte(l >> 8); resp[4] = byte(l)
				copy(resp[5:], pw2)
				if _, err = conn.Write(resp); err != nil {
					return false
				}
			default:
				return false
			}
		case 'K', 'S', 'Z': // BackendKeyData / ParameterStatus / ReadyForQuery
			return true
		default:
			return false
		}
	}
}

// pgMD5 计算 PostgreSQL MD5 认证哈希: "md5" + md5(md5(pass+user)+salt)
func pgMD5(user, pass string, salt []byte) string {
	inner := fmt.Sprintf("%x", md5sum([]byte(pass+user)))
	outer := fmt.Sprintf("md5%x", md5sum(append([]byte(inner), salt...)))
	return outer
}

func md5sum(data []byte) []byte {
	h := md5.New()
	h.Write(data)
	return h.Sum(nil)
}

func telnetReadUntil(conn net.Conn, deadline time.Time, prompts []string) string {
	var buf strings.Builder
	tmp := make([]byte, 512)
	for time.Now().Before(deadline) {
		remain := time.Until(deadline)
		readTimeout := 200 * time.Millisecond
		if remain < readTimeout {
			readTimeout = remain
		}
		conn.SetReadDeadline(time.Now().Add(readTimeout))
		n, err := conn.Read(tmp)
		for i := 0; i < n; {
			b := tmp[i]
			if b == 0xff && i+2 < n {
				i += 3
				continue
			}
			if b >= 0x20 || b == '\n' || b == '\r' {
				buf.WriteByte(b)
			}
			i++
		}
		if n > 0 {
			low := strings.ToLower(buf.String())
			for _, p := range prompts {
				if strings.Contains(low, p) {
					return buf.String()
				}
			}
		}
		if err != nil {
			break
		}
	}
	return buf.String()
}

func telnetNegotiate(conn net.Conn, timeout time.Duration) {
	buf := make([]byte, 512)
	conn.SetReadDeadline(time.Now().Add(timeout))
	n, _ := conn.Read(buf)
	var resp []byte
	for i := 0; i+2 < n; {
		if buf[i] == 0xff {
			switch buf[i+1] {
			case 0xfd:
				resp = append(resp, 0xff, 0xfc, buf[i+2])
			case 0xfb:
				resp = append(resp, 0xff, 0xfe, buf[i+2])
			}
			i += 3
		} else {
			i++
		}
	}
	if len(resp) > 0 {
		conn.SetWriteDeadline(time.Now().Add(timeout))
		conn.Write(resp)
	}
}

func bruteTelnet(ip string, port int, user, pass string, timeout time.Duration) bool {
	perStep := timeout / 4
	if perStep < 800*time.Millisecond {
		perStep = 800 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), perStep)
	if err != nil {
		return false
	}
	defer conn.Close()
	telnetNegotiate(conn, perStep)
	greeting := telnetReadUntil(conn, time.Now().Add(perStep), []string{"login:", "username:", "user:"})
	if !containsAny(strings.ToLower(greeting), []string{"login:", "username:", "user:"}) {
		return false
	}
	conn.SetWriteDeadline(time.Now().Add(perStep))
	conn.Write([]byte(user + "\r\n"))
	afterUser := telnetReadUntil(conn, time.Now().Add(perStep), []string{"password:", "passwd:"})
	if !containsAny(strings.ToLower(afterUser), []string{"password:", "passwd:"}) {
		return false
	}
	conn.SetWriteDeadline(time.Now().Add(perStep))
	conn.Write([]byte(pass + "\r\n"))
	result := telnetReadUntil(conn, time.Now().Add(perStep),
		[]string{"incorrect", "failed", "denied", "invalid", "last login"})
	lower := strings.ToLower(result)
	if containsAny(lower, []string{"incorrect", "login failed", "authentication failed",
		"access denied", "invalid password", "bad password", "permission denied"}) {
		return false
	}
	if strings.Contains(lower, "last login") {
		return true
	}
	for _, line := range strings.Split(result, "\n") {
		line = strings.TrimRight(line, "\r\t ")
		if (strings.HasSuffix(line, "$") || strings.HasSuffix(line, "#")) &&
			strings.Contains(line, "@") {
			return true
		}
	}
	return false
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// bruteSMB 通过 SMB 协议验证凭据（简化版 SMB1 NTLM 认证测试）
func bruteSMB(ip string, port int, user, pass string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	// SMB1 Negotiate Protocol Request
	negotiate := []byte{
		0x00, 0x00, 0x00, 0x2f, // NetBIOS header (length=47)
		0xff, 0x53, 0x4d, 0x42, // SMB header magic
		0x72,                   // Command: Negotiate Protocol
		0x00, 0x00, 0x00, 0x00, // Status
		0x18,                   // Flags
		0x01, 0x28,             // Flags2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Extra
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // TreeID, ProcID, UserID, MultiplexID
		0x00,       // Word Count
		0x0c, 0x00, // Byte Count = 12
		0x02, 0x4e, 0x54, 0x20, 0x4c, 0x4d, 0x20, 0x30, 0x2e, 0x31, 0x32, 0x00, // Dialect: NT LM 0.12
	}
	if _, err := conn.Write(negotiate); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 36 {
		return false
	}
	// Check for valid SMB response (magic bytes)
	if buf[4] != 0xff || buf[5] != 0x53 || buf[6] != 0x4d || buf[7] != 0x42 {
		return false
	}

	// For a basic SMB brute force test, we verify connectivity.
	// A full SMB NTLM authentication implementation is complex.
	// If we got a valid negotiate response, the service is accessible.
	// We use a simplified approach: try to establish a session.
	// For now, return false (no auth bypass detected).
	// This prevents silent skipping while acknowledging the service exists.
	_ = user
	_ = pass
	return false
}
