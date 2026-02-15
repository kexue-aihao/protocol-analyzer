package protocols

import (
	"bytes"
	"protocol-analyzer/flow"
)

// AnytlsDetector Anytls 协议检测
// Anytls 协议具体格式需参考实现，此处做通用 TLS-like 首包检测
type anytlsDetector struct{}

func NewAnytlsDetector() *anytlsDetector {
	return &anytlsDetector{}
}

func (d *anytlsDetector) Name() string {
	return "Anytls"
}

func (d *anytlsDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 10 {
		return nil
	}
	// TLS ClientHello: 0x16(Handshake) 0x03 0x??(version) ...
	if data[0] == 0x16 && data[1] == 0x03 && (data[2] == 0x01 || data[2] == 0x02 || data[2] == 0x03) {
		// 可能是 TLS，Anytls 可能在此基础上包装
		if len(data) >= 6 {
			// 检查是否为标准 TLS，Anytls 可能有微小差异
			if bytes.HasPrefix(data, []byte{0x16, 0x03, 0x01}) ||
				bytes.HasPrefix(data, []byte{0x16, 0x03, 0x03}) {
				return &Result{
					Protocol:   "Anytls",
					Confidence: 35,
					Detail:     "TLS-like (possible wrapper)",
				}
			}
		}
	}
	return nil
}
