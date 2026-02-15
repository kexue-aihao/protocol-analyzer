package protocols

import (
	"protocol-analyzer/flow"
)

// Trojan 检测器（参考 Trojan-killer/Xray-core: https://github.com/XTLS/Xray-core）
// Trojan-GFW: hex(SHA224(password)) + "\r\n" = 56 hex + CRLF = 58 字节
// 部分实现: hex(SHA256(password)) + "\r\n" = 64 hex + CRLF = 66 字节
// 参考: https://trojan-gfw.github.io/trojan/authenticator
type trojanDetector struct{}

func NewTrojanDetector() *trojanDetector {
	return &trojanDetector{}
}

func (d *trojanDetector) Name() string {
	return "Trojan"
}

func (d *trojanDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 58 {
		return nil
	}
	// SHA224: 56 hex + CRLF
	if len(data) >= 58 && data[56] == '\r' && data[57] == '\n' {
		hexOk := true
		for i := 0; i < 56 && hexOk; i++ {
			c := data[i]
			hexOk = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		}
		if hexOk {
			return &Result{
				Protocol:   "Trojan",
				Confidence: 92,
				Detail:     "Xray: SHA224 hex hash",
			}
		}
	}
	// SHA256: 64 hex + CRLF（部分实现）
	if len(data) >= 66 && data[64] == '\r' && data[65] == '\n' {
		hexOk := true
		for i := 0; i < 64 && hexOk; i++ {
			c := data[i]
			hexOk = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		}
		if hexOk {
			return &Result{
				Protocol:   "Trojan",
				Confidence: 90,
				Detail:     "Xray: SHA256 hex hash",
			}
		}
	}
	// 明文密码 + CRLF
	for i := 0; i < len(data)-1; i++ {
		if data[i] == '\r' && data[i+1] == '\n' {
			return &Result{
				Protocol:   "Trojan",
				Confidence: 72,
				Detail:     "plaintext password",
			}
		}
	}
	return nil
}
