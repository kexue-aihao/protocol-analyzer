# 代理协议识别器

基于 Go + gopacket + libpcap 的实时抓包与协议识别程序，面向 **Debian / Ubuntu**。

## 支持协议

| 协议 | 识别方式 | 置信度 |
|------|----------|--------|
| VMess | 首字节 0x01 + 固定结构 | 高 |
| VLESS | 16B UUID + addons + 地址 | 高 |
| Trojan | 56 字节 hex(SHA224) + CRLF | 高 |
| Shadowsocks | 高熵启发式 | 低 |
| Hysteria2 / Tuic | QUIC 长包头 (UDP) | 中 |
| Anytls | TLS-like 首包 | 中 |

## 环境要求

- Debian / Ubuntu
- libpcap
- Go 1.21+

## 安装依赖 (Debian/Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y libpcap-dev
```

## 编译

```bash
make build
# 或
go build -o protocol-analyzer .
```

## 使用方法

### 1. 列出网卡

```bash
./protocol-analyzer -l
```

### 2. 指定网卡抓包

```bash
sudo ./protocol-analyzer -i eth0
```

抓取所有接口：

```bash
sudo ./protocol-analyzer -i any
```

### 3. 常用参数

- `-i <网卡>`：指定网卡（必填），如 eth0、ens33、any
- `-f <BPF>`：BPF 过滤，默认 `tcp or udp`
- `-n <数量>`：最大跟踪连接数，默认 10000
- `-l`：列出网卡后退出

示例：只抓目标端口 443：

```bash
sudo ./protocol-analyzer -i eth0 -f "tcp port 443"
```

## 输出示例

```
[TCP 192.168.1.100:54321 -> 1.2.3.4:443] VMess (置信度 85%) version=1, cmd=0
[UDP 192.168.1.100:54322 -> 5.6.7.8:443] QUIC (Hysteria2/Tuic) (置信度 75%) QUIC long header
```

## 项目结构

```
protocol-analyzer/
├── Makefile              # Linux 编译
├── go.mod
├── go.sum
├── main.go               # 入口与 CLI
├── README.md
├── capture/
│   └── capture.go        # 抓包逻辑
├── flow/
│   └── tracker.go        # TCP 流跟踪
└── protocols/            # 协议检测器
    ├── detector.go
    ├── aggregator.go
    ├── vmess.go
    ├── vless.go
    ├── trojan.go
    ├── shadowsocks.go
    ├── quic.go           # Hysteria2 / Tuic (UDP)
    └── anytls.go
```

## 注意事项

1. **权限**：抓包需要 root，请使用 `sudo`
2. **加密协议**：无法解密，识别依赖首包结构和启发式规则
3. **误报**：Shadowsocks 等全加密协议易与其它高熵流量混淆
