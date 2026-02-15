package protocols

import (
	"protocol-analyzer/flow"
)

// Result 协议检测结果
type Result struct {
	Protocol string
	Confidence int    // 0-100
	Detail   string
}

// Detector 协议检测器接口
type Detector interface {
	Name() string
	Detect(f *flow.TCPFlow) *Result
}

// UDPResult UDP 协议检测结果
type UDPResult struct {
	Protocol  string
	Confidence int
	Detail    string
}

// UDPDetector UDP 协议检测器
type UDPDetector interface {
	Name() string
	DetectUDP(payload []byte, srcPort, dstPort uint16) *UDPResult
}
