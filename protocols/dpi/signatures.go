package dpi

// Sig 协议签名：偏移 + 模式 + 协议名 + 置信度
type Sig struct {
	Offset     int      // 在载荷中的偏移（-1 表示任意位置）
	Pattern    []byte   // 必须匹配的字节模式
	AltPattern [][]byte // 或模式（任一匹配即可，空则忽略 Pattern）
	Protocol   string
	Confidence int
	Detail     string
}

// TCPSignatures TCP 应用层协议签名（按优先级排序，高置信度优先）
var TCPSignatures = []Sig{
	// HTTP 明文（优先级高，特征明显）
	{Offset: 0, Pattern: []byte("HTTP/1."), Protocol: "HTTP", Confidence: 98, Detail: "HTTP 明文"},
	{Offset: 0, Pattern: []byte("GET "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP GET"},
	{Offset: 0, Pattern: []byte("POST "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP POST"},
	{Offset: 0, Pattern: []byte("HEAD "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP HEAD"},
	{Offset: 0, Pattern: []byte("PUT "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP PUT"},
	{Offset: 0, Pattern: []byte("DELETE "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP DELETE"},
	{Offset: 0, Pattern: []byte("CONNECT "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP CONNECT"},
	{Offset: 0, Pattern: []byte("OPTIONS "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP OPTIONS"},
	{Offset: 0, Pattern: []byte("PATCH "), Protocol: "HTTP", Confidence: 98, Detail: "HTTP PATCH"},

	// SSH
	{Offset: 0, Pattern: []byte("SSH-2.0-"), Protocol: "SSH", Confidence: 98, Detail: "SSH2"},
	{Offset: 0, Pattern: []byte("SSH-1.99-"), Protocol: "SSH", Confidence: 95, Detail: "SSH1.99"},

	// TLS/SSL 握手
	{Offset: 0, Pattern: []byte{0x16, 0x03, 0x01}, Protocol: "TLS", Confidence: 95, Detail: "TLS 1.0 ClientHello"},
	{Offset: 0, Pattern: []byte{0x16, 0x03, 0x02}, Protocol: "TLS", Confidence: 95, Detail: "TLS 1.1 ClientHello"},
	{Offset: 0, Pattern: []byte{0x16, 0x03, 0x03}, Protocol: "TLS", Confidence: 95, Detail: "TLS 1.2/1.3 ClientHello"},
	{Offset: 0, Pattern: []byte{0x16, 0x03, 0x00}, Protocol: "SSL/TLS", Confidence: 92, Detail: "SSL 3.0"},

	// DNS over TCP（2 字节长度前缀 + DNS 包，offset 4 为 Flags）
	{Offset: 4, AltPattern: [][]byte{{0x01, 0x00}, {0x81, 0x80}, {0x80, 0x00}}, Protocol: "DNS-TCP", Confidence: 88, Detail: "DNS over TCP"},

	// SOCKS 代理
	{Offset: 0, Pattern: []byte{0x05}, Protocol: "SOCKS5", Confidence: 75, Detail: "SOCKS5 版本"},
	{Offset: 0, Pattern: []byte{0x04}, Protocol: "SOCKS4", Confidence: 75, Detail: "SOCKS4 版本"},

	// FTP
	{Offset: 0, Pattern: []byte("USER "), Protocol: "FTP", Confidence: 95, Detail: "FTP USER"},
	{Offset: 0, Pattern: []byte("PASS "), Protocol: "FTP", Confidence: 95, Detail: "FTP PASS"},
	{Offset: 0, Pattern: []byte("220 "), Protocol: "FTP", Confidence: 90, Detail: "FTP 服务就绪"},

	// SMTP
	{Offset: 0, Pattern: []byte("EHLO "), Protocol: "SMTP", Confidence: 95, Detail: "SMTP EHLO"},
	{Offset: 0, Pattern: []byte("HELO "), Protocol: "SMTP", Confidence: 95, Detail: "SMTP HELO"},
	{Offset: 0, Pattern: []byte("220 "), Protocol: "SMTP", Confidence: 75, Detail: "SMTP 服务就绪"},

	// POP3
	{Offset: 0, Pattern: []byte("+OK "), Protocol: "POP3", Confidence: 85, Detail: "POP3 响应"},
	{Offset: 0, Pattern: []byte("USER "), Protocol: "POP3", Confidence: 90, Detail: "POP3 USER"},

	// IMAP
	{Offset: 0, Pattern: []byte("* OK "), Protocol: "IMAP", Confidence: 95, Detail: "IMAP 就绪"},
	{Offset: 0, Pattern: []byte("a001 "), Protocol: "IMAP", Confidence: 80, Detail: "IMAP 命令"},

	// MySQL（需 payload 长度>=5，首包长度字段 + 协议版本 0x0a）
	{Offset: 4, Pattern: []byte{0x0a}, Protocol: "MySQL", Confidence: 88, Detail: "MySQL handshake"},

	// PostgreSQL
	{Offset: 0, Pattern: []byte{0x00, 0x00, 0x00, 0x08}, Protocol: "PostgreSQL", Confidence: 90, Detail: "PostgreSQL 启动"},

	// Redis
	{Offset: 0, Pattern: []byte("*1\r\n$4\r\n"), Protocol: "Redis", Confidence: 90, Detail: "Redis 命令"},
	{Offset: 0, Pattern: []byte("+PONG"), Protocol: "Redis", Confidence: 95, Detail: "Redis PONG"},

	// MongoDB wire protocol
	{Offset: 0, Pattern: []byte{0x10, 0x00, 0x00, 0x00}, Protocol: "MongoDB", Confidence: 85, Detail: "MongoDB OP_MSG"},

	// RDP
	{Offset: 0, Pattern: []byte{0x03, 0x00, 0x00}, Protocol: "RDP", Confidence: 92, Detail: "RDP TPKT"},

	// SMB/CIFS（NetBIOS Session Service）
	{Offset: 0, Pattern: []byte{0x00, 0x00, 0x00, 0x2f}, Protocol: "SMB", Confidence: 85, Detail: "SMB NetBIOS"},

	// RTSP
	{Offset: 0, Pattern: []byte("OPTIONS "), Protocol: "RTSP", Confidence: 90, Detail: "RTSP OPTIONS"},
	{Offset: 0, Pattern: []byte("RTSP/1."), Protocol: "RTSP", Confidence: 95, Detail: "RTSP 响应"},

	// WebSocket（升级请求，需在 HTTP 之后识别）
	{Offset: 0, Pattern: []byte("Sec-WebSocket-Key:"), Protocol: "WebSocket", Confidence: 95, Detail: "WebSocket 握手"},
}

// UDPSignatures UDP 协议签名
var UDPSignatures = []Sig{
	// DNS
	{Offset: 0, Pattern: []byte{0x00, 0x00}, Protocol: "DNS", Confidence: 80, Detail: "DNS 查询/响应"},
	{Offset: 2, Pattern: []byte{0x01, 0x00}, Protocol: "DNS", Confidence: 85, Detail: "DNS 标志"},

	// NTP
	{Offset: 0, Pattern: []byte{0x1b}, Protocol: "NTP", Confidence: 75, Detail: "NTP 客户端"},
	{Offset: 0, Pattern: []byte{0x23}, Protocol: "NTP", Confidence: 75, Detail: "NTP 服务器"},

	// QUIC（已在 protocols/quic 处理，此处可选补充）
	{Offset: 0, AltPattern: [][]byte{{0xc0}, {0xc1}, {0xc2}, {0xc3}}, Protocol: "QUIC", Confidence: 70, Detail: "QUIC 长包头"},
}
