package protocols

import (
	"fmt"
	"protocol-analyzer/flow"
)

// VLESS 检测器（参考 Xray-core proxy/vless: https://github.com/XTLS/Xray-core）
// VLESS 首包: 16B UUID + 1B addons_len + [addons] + 1B addr_type + address...
// 参考: https://xtls.github.io/en/config/outbounds/vless.html
type vlessDetector struct{}

func NewVLESSDetector() *vlessDetector {
	return &vlessDetector{}
}

func (d *vlessDetector) Name() string {
	return "VLESS"
}

func (d *vlessDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 18 {
		return nil
	}
	// UUID 不能全 0
	if isAllZero(data[:16]) {
		return nil
	}
	// UUID 版本/变体：VLESS 支持 UUIDv4/v5 或映射 ID
	// addons_len 通常为 0，最大 255
	addonsLen := int(data[16])
	if addonsLen > 32 {
		return nil
	}
	addrPos := 17 + addonsLen
	if len(data) <= addrPos {
		return nil
	}
	atyp := data[addrPos]
	// Xray: 1=ipv4, 2=domain, 3=ipv6
	if atyp != 1 && atyp != 2 && atyp != 3 {
		return nil
	}
	// 校验后续地址长度合理性（Xray VLESS 格式）
	if atyp == 1 && len(data) < addrPos+1+4+2 {
		return nil // IPv4: 4B addr + 2B port
	}
	if atyp == 2 && len(data) < addrPos+1+1+2 {
		return nil // Domain: 1B len + domain + 2B port
	}
	if atyp == 3 && len(data) < addrPos+1+16+2 {
		return nil // IPv6: 16B addr + 2B port
	}
	return &Result{
		Protocol:   "VLESS",
		Confidence: 85,
		Detail:     fmt.Sprintf("Xray: addr_type=%d", atyp),
	}
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
