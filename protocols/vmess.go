package protocols

import (
	"fmt"
	"protocol-analyzer/flow"
)

// VMess 检测器（参考 Xray-core/v2ray VMess 协议: https://github.com/XTLS/Xray-core）
// VMess 请求: 0x01(version) + 16B IV + 16B Key + 1B V + 1B Opt + 2B P + 1B Sec + 1B Cmd + ...
// 参考: https://xtls.github.io/en/development/protocols/vmess.html
type vmessDetector struct{}

func NewVMessDetector() *vmessDetector {
	return &vmessDetector{}
}

func (d *vmessDetector) Name() string {
	return "VMess"
}

func (d *vmessDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 39 {
		return nil
	}
	// 首字节必须为 0x01 (VMess 版本)
	if data[0] != 0x01 {
		return nil
	}
	// IV/Key 为随机字节，不做值校验
	// data[33] V: Response Auth, data[34] Opt: Options
	opt := data[34]
	if opt > 0xff {
		return nil
	}
	// P: 2B padding length (big-endian)
	p := int(data[35])<<8 | int(data[36])
	if p > 1024 {
		return nil // padding 过大可疑
	}
	// Sec: 安全类型 0=legacy, 1=auto, 2=aes-128-gcm, 3=chacha20-poly1305
	sec := data[37]
	if sec > 3 {
		return nil
	}
	// Cmd: 0=TCP, 1=UDP, 2=Mux, 3=MuxCool
	cmd := data[38]
	if cmd > 3 {
		return nil
	}
	cmdStr := []string{"TCP", "UDP", "Mux", "MuxCool"}[cmd]
	return &Result{
		Protocol:   "VMess",
		Confidence: 88,
		Detail:     fmt.Sprintf("Xray: ver=1, cmd=%s, sec=%d", cmdStr, sec),
	}
}
