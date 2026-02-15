package dpi

// DetectUDP 对 UDP 载荷执行 DPI 深度包检测
func DetectUDP(payload []byte) *UDPResult {
	if len(payload) < 2 {
		return nil
	}
	sig := Match(payload, UDPSignatures)
	if sig == nil {
		return nil
	}
	return &UDPResult{
		Protocol:   sig.Protocol,
		Confidence: sig.Confidence,
		Detail:     "DPI:" + sig.Detail,
	}
}

// UDPResult UDP DPI 检测结果
type UDPResult struct {
	Protocol   string
	Confidence int
	Detail     string
}
