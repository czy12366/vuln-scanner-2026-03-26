# VulnScan - 内网漏洞扫描工具

> 仅限授权的安全审计、渗透测试及网络安全研究使用。

## 功能模块

| 阶段 | 模块 | 说明 |
|------|------|------|
| 1 | 主机发现 | ICMP/TCP 存活探测 |
| 2 | 端口扫描 | 并发 TCP 扫描 + 服务识别 |
| 3 | Web 探测 | HTTP/HTTPS 指纹识别、标题、状态码 |
| 4 | POC 检测 | 内置 POC + 兼容 Nuclei YAML 模板 |
| 5 | 弱口令爆破 | SSH/FTP/MySQL/Redis/MongoDB/MSSQL/PostgreSQL/Telnet |

## 快速开始

```bash
# 编译
go build -o vuln-scanner .

# 基础扫描
vuln-scanner scan -t 192.168.1.0/24

# 完整扫描
vuln-scanner scan -t 192.168.1.0/24 -p 1-65535 -c 200 --mode full

# 使用 nuclei-templates
vuln-scanner scan -t 192.168.1.0/24 --poc-dir /path/to/nuclei-templates/http

# 指定输出格式
vuln-scanner scan -t 192.168.1.0/24 -f xlsx,html,json,txt -o ./report

# 使用配置文件
vuln-scanner scan -t 192.168.1.0/24 --config config.yaml
```

## 命令参数

```
-t, --target          扫描目标: IP/CIDR/范围 (必填)
-p, --ports           端口: top100/top1000/1-65535/22,80,443 (默认: top1000)
-c, --concurrency     并发数 (默认: 100)
    --timeout         超时毫秒 (默认: 3000)
    --brute-timeout   爆破超时毫秒 (默认: 5000)
    --mode            扫描模式: fast/standard/full (默认: standard)
-o, --output          报告目录 (默认: ./report_时间戳)
-f, --format          报告格式: xlsx,html,json,txt (默认: xlsx,html,json,txt)
    --config          配置文件路径 (默认: ./config.yaml)
    --poc-dir         POC 目录 (默认: 内置 POC)
    --poc-tags        POC 标签过滤 (如: rce,sqli)
    --poc-severity    严重度过滤 (默认: critical,high,medium)
    --user-dict       用户名字典路径
    --pass-dict       密码字典路径
    --skip-ping       跳过存活探测
    --skip-web        跳过 Web 探测
    --skip-poc        跳过 POC 检测
    --skip-brute      跳过弱口令爆破
    --brute-protocols 爆破协议 (默认: ssh,ftp,mysql,redis,mssql,smb,rdp,mongodb,telnet)
    --accept-terms    跳过免责声明确认
```

## 配置文件 (config.yaml)

```yaml
scan:
  mode: standard        # fast / standard / full
  ports: top1000
  concurrency: 100
  timeout: 3000
  brute_timeout: 5000

wordlists:
  usernames: ""         # 留空使用内置字典
  passwords: ""

poc:
  dir: ""               # 留空使用内置 POC
  tags: ""
  severity: critical,high,medium

output:
  dir: ""
  format: xlsx,html,json,txt
```

> 命令行参数优先级高于配置文件。

## 报告格式

每个扫描阶段结束后自动生成所有格式的中间报告，文件名含时间戳：

```
report_20240101_120000.xlsx   # Excel 表格（推荐）
report_20240101_120000.html   # HTML 可视化报告
report_20240101_120000.json   # JSON 结构化数据
report_20240101_120000.txt    # 纯文本摘要
```

## POC 引擎 - Nuclei 模板支持

支持直接使用 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)，无需修改模板文件。

**智能匹配逻辑：**
- `http` 类模板 → 只对识别为 HTTP/HTTPS 的端口运行
- `network` 类模板 → 优先匹配端口扫描识别的 `service` 名（支持非默认端口）
- 兜底通过 `servicePortMap` 端口号匹配（service 识别失败时）

**支持的 Matcher 类型：** `word`、`status`、`regex`，支持 `matchers-condition: and/or`、`negative`、`part: body/header`

**不支持：** `dsl`、`headless`、`code`、`javascript` 类型模板

```bash
# 下载 nuclei-templates 后使用
git clone https://github.com/projectdiscovery/nuclei-templates
vuln-scanner scan -t 192.168.1.0/24 --poc-dir ./nuclei-templates/http --poc-severity critical,high
```

## 弱口令爆破说明

- 每个服务最多 3 并发，找到凭证立即停止，服务级并发数 = `concurrency / 10`（最大 20）
- 优先通过端口扫描识别的 `service` 名匹配协议，支持非默认端口（如 Redis 跑在 16379）
- **Telnet**：正确处理 IAC 协商 → 等待 `login:` 提示 → 等待 `password:` 提示 → 严格判断结果。未出现登录提示直接跳过，失败关键词优先判断，成功仅认 `last login`/`welcome to`/行末 ` $` ` #` 提示符，彻底消除误报
- **Redis**：空密码时额外执行 SET 命令验证，避免将无密码实例误报为空密码弱口令
- **MySQL/MSSQL/PostgreSQL**：全部使用 `PingContext` + `context.WithTimeout` 严格控制超时，防止卡顿
- **MongoDB**：发送真实 isMaster 握手包验证，不再以 TCP 连通作为成功依据

## 扫描模式

| 模式 | 端口 | 并发 | POC | 爆破 |
|------|------|------|-----|------|
| fast | top100 | 200 | 跳过 | 跳过 |
| standard | top1000 | 100 | 执行 | 执行 |
| full | 1-65535 | 50 | 执行 | 执行 |

## 免责声明

本工具仅供授权的安全审计、渗透测试及网络安全研究使用。使用前必须获得目标系统所有者的明确书面授权。未经授权使用属于违法行为，产生的一切后果由使用者自行承担。
