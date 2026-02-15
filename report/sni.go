package report

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// ExtractTLSSNI 从 TLS ClientHello 载荷中提取 SNI（Server Name Indication）
// 若非 TLS 或无法解析则返回空字符串
func ExtractTLSSNI(payload []byte) string {
	// TLS Record: Type(1) Version(2) Length(2) = 5 bytes
	// Handshake: Type(1) Length(3) Version(2) Random(32) = 38 bytes
	// SessionID length(1) + SessionID + CipherSuites length(2) + ...
	if len(payload) < 43 {
		return ""
	}
	if payload[0] != 0x16 { // Handshake
		return ""
	}
	if payload[5] != 0x01 { // Client Hello
		return ""
	}
	// Skip to Session ID
	pos := 43
	if pos+1 > len(payload) {
		return ""
	}
	sidLen := int(payload[pos])
	pos += 1 + sidLen
	if pos+2 > len(payload) {
		return ""
	}
	// Cipher suites length
	csLen := int(payload[pos])<<8 | int(payload[pos+1])
	pos += 2 + csLen
	if pos+1 > len(payload) {
		return ""
	}
	// Compression length
	compLen := int(payload[pos])
	pos += 1 + compLen
	if pos+2 > len(payload) {
		return ""
	}
	// Extensions length
	extLen := int(payload[pos])<<8 | int(payload[pos+1])
	pos += 2
	end := pos + extLen
	if end > len(payload) {
		end = len(payload)
	}
	for pos+4 <= end {
		typ := int(payload[pos])<<8 | int(payload[pos+1])
		length := int(payload[pos+2])<<8 | int(payload[pos+3])
		pos += 4
		if pos+length > end {
			break
		}
		if typ == 0 { // server_name
			if length < 5 || pos+5 > end {
				break
			}
			// List length (server_name list)
			listLen := int(payload[pos])<<8 | int(payload[pos+1])
			pos += 2
			if listLen < 3 || pos+3 > end {
				break
			}
			// Name type (0 = host_name)
			if payload[pos] != 0 {
				break
			}
			nameLen := int(payload[pos+1])<<8 | int(payload[pos+2])
			pos += 3
			if pos+nameLen > end {
				break
			}
			return string(payload[pos : pos+nameLen])
		}
		pos += length
	}
	return ""
}

// ExtractHTTPHost 从明文 HTTP 请求中提取 Host 头
// 若非 HTTP 或无法解析则返回空字符串
func ExtractHTTPHost(payload []byte) string {
	if len(payload) < 14 {
		return ""
	}
	// HTTP 请求行: METHOD /path HTTP/1.x\r\n
	// 仅支持 HTTP/1.x 请求
	if !bytes.HasPrefix(bytes.ToUpper(payload), []byte("GET ")) &&
		!bytes.HasPrefix(bytes.ToUpper(payload), []byte("POST ")) &&
		!bytes.HasPrefix(bytes.ToUpper(payload), []byte("HEAD ")) &&
		!bytes.HasPrefix(bytes.ToUpper(payload), []byte("PUT ")) &&
		!bytes.HasPrefix(bytes.ToUpper(payload), []byte("DELETE ")) &&
		!bytes.HasPrefix(bytes.ToUpper(payload), []byte("CONNECT ")) &&
		!bytes.HasPrefix(bytes.ToUpper(payload), []byte("OPTIONS ")) {
		return ""
	}
	hostKey := []byte("\r\nHost:")
	hostKeyAlt := []byte("\r\nhost:")
	idx := bytes.Index(payload, hostKey)
	if idx < 0 {
		idx = bytes.Index(payload, hostKeyAlt)
	}
	if idx < 0 {
		return ""
	}
	pos := idx + len(hostKey)
	if pos >= len(payload) {
		return ""
	}
	// 跳过冒号后的空格
	for pos < len(payload) && (payload[pos] == ' ' || payload[pos] == '\t') {
		pos++
	}
	end := pos
	for end < len(payload) && payload[end] != '\r' && payload[end] != '\n' {
		end++
	}
	if end > pos {
		return string(bytes.TrimSpace(payload[pos:end]))
	}
	return ""
}

var (
	rdnsCache   = make(map[string]string)
	rdnsCacheMu sync.RWMutex
)

// LookupHostByIP 对目标 IP 做反向 DNS 解析获取域名，带缓存和超时
func LookupHostByIP(ip string) string {
	if ip == "" {
		return ""
	}
	rdnsCacheMu.RLock()
	if h, ok := rdnsCache[ip]; ok {
		rdnsCacheMu.RUnlock()
		return h
	}
	rdnsCacheMu.RUnlock()

	ch := make(chan []string, 1)
	go func() {
		names, _ := net.LookupAddr(ip)
		ch <- names
	}()
	var names []string
	select {
	case names = <-ch:
	case <-time.After(800 * time.Millisecond):
		names = nil
	}
	rdnsCacheMu.Lock()
	defer rdnsCacheMu.Unlock()
	if len(names) > 0 {
		host := names[0]
		if len(host) > 0 && host[len(host)-1] == '.' {
			host = host[:len(host)-1]
		}
		rdnsCache[ip] = host
		return host
	}
	rdnsCache[ip] = ""
	return ""
}

// GetTargetSite 获取流量目标站点域名：优先 TLS SNI，其次 HTTP Host，再次反向 DNS，最后为 IP:端口
func GetTargetSite(payload []byte, dstIP string, dstPort uint16) string {
	// 1. TLS 明文握手时可从 SNI 获取目标域名
	sni := ExtractTLSSNI(payload)
	if sni != "" {
		if dstPort != 443 && dstPort != 0 {
			return sni + ":" + strconv.Itoa(int(dstPort))
		}
		return sni
	}
	// 2. 明文 HTTP 可从 Host 头获取访问的网站
	httpHost := ExtractHTTPHost(payload)
	if httpHost != "" {
		if dstPort != 80 && dstPort != 8080 && dstPort != 0 {
			return httpHost + ":" + strconv.Itoa(int(dstPort))
		}
		return httpHost
	}
	// 3. 代理/加密流量：通过反向 DNS 解析目标 IP 获取域名
	host := LookupHostByIP(dstIP)
	if host != "" {
		return host + ":" + strconv.Itoa(int(dstPort))
	}
	// 4. 无法获取域名时回退为 IP:端口
	return fmt.Sprintf("%s:%d", dstIP, dstPort)
}

// GetVisitedDomain 获取用户通过此连接实际访问的网站域名
// 对于直接 HTTPS/HTTP：返回 SNI 或 Host；对于代理流量：返回代理服务器目标（无法得知真实访问网站）
// 注：QUIC 流量（Hysteria2/Tuic）的 Initial 包在 QUIC v1 中加密，无法从明文提取 SNI
func GetVisitedDomain(payload []byte, dstIP string, dstPort uint16) string {
	sni := ExtractTLSSNI(payload)
	if sni != "" {
		return sni
	}
	httpHost := ExtractHTTPHost(payload)
	if httpHost != "" {
		return httpHost
	}
	// 代理流量：只能得到目标服务器（代理节点），无法得知用户真实访问的网站
	return LookupHostByIP(dstIP)
}

