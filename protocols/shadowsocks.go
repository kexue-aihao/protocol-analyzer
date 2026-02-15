package protocols

import (
	"math"
	"protocol-analyzer/flow"
)

// Shadowsocks 检测器（Xray-core/v2ray 兼容: https://github.com/XTLS/Xray-core）
// SS 全加密（AEAD: aes-256-gcm, chacha20-ietf-poly1305 等），无固定首包特征
// 首包: [1B addr_type][addr][2B port][加密载荷]，整体加密后呈高熵
type shadowsocksDetector struct{}

func NewShadowsocksDetector() *shadowsocksDetector {
	return &shadowsocksDetector{}
}

func (d *shadowsocksDetector) Name() string {
	return "Shadowsocks"
}

func (d *shadowsocksDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 16 {
		return nil
	}
	// SS 首包通常是 [1B addr_type][addr][2B port]，加密后看起来像随机
	// 高熵、无明显可打印 ASCII、长度适中
	sz := 64
	if len(data) < sz {
		sz = len(data)
	}
	entropy := estimateEntropy(data[:sz])
	if entropy < 4.5 {
		return nil // 可打印文本或低熵，不太像 SS
	}
	// 排除已识别的协议后，作为 SS 候选（Xray/v2ray AEAD）
	return &Result{
		Protocol:   "Shadowsocks",
		Confidence: 48,
		Detail:     "Xray: heuristic (high entropy, AEAD)",
	}
}

func estimateEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	m := make(map[byte]int)
	for _, c := range b {
		m[c]++
	}
	var e float64
	n := float64(len(b))
	for _, count := range m {
		p := float64(count) / n
		if p > 0 {
			e -= p * log2(p)
		}
	}
	return e
}

func log2(x float64) float64 {
	if x <= 0 {
		return 0
	}
	return math.Log2(x)
}
