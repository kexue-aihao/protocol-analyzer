package protocols

import "protocol-analyzer/flow"

// Hysteria2 / Tuic 均为 QUIC 协议，此处基于 UDP 的 QUIC 首包检测
// QUIC 长包头: 1B flags(格式位1) + 4B version + 1B DCID len + DCID + 1B SCID len + SCID + ...
// 客户端 Initial: 首字节 0b11xx_xxxx 或 0b10xx_xxxx

// DetectQUIC 检测 UDP 包是否为 QUIC（Hysteria2/Tuic 均基于 QUIC）
func DetectQUIC(payload []byte) *UDPResult {
	if len(payload) < 6 {
		return nil
	}
	// QUIC 长包头: 首字节最高位为 1
	if payload[0]&0x80 == 0 {
		return nil
	}
	// 常见 QUIC 版本: 0x00000001 (RFC 9000), 0x6b3343cf (Google QUIC 46) 等
	// payload[1:5] 为 version (big-endian)
	return &UDPResult{
		Protocol:   "QUIC (Hysteria2/Tuic)",
		Confidence: 75,
		Detail:     "QUIC long header",
	}
}

// Hysteria2Detector 检测 Hysteria2 (QUIC-based)
type hysteria2Detector struct{}

func NewHysteria2Detector() *hysteria2Detector {
	return &hysteria2Detector{}
}

func (d *hysteria2Detector) Name() string {
	return "Hysteria2"
}

func (d *hysteria2Detector) Detect(_ *flow.TCPFlow) *Result {
	// Hysteria2 主要走 UDP/QUIC，TCP 上较少
	return nil
}

// TuicDetector 检测 Tuic (QUIC-based)
type tuicDetector struct{}

func NewTuicDetector() *tuicDetector {
	return &tuicDetector{}
}

func (d *tuicDetector) Name() string {
	return "Tuic"
}

func (d *tuicDetector) Detect(_ *flow.TCPFlow) *Result {
	return nil
}
