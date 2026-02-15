package protocols

import "protocol-analyzer/flow"

// Aggregator 聚合所有检测器，返回最佳匹配
type Aggregator struct {
	detectors []Detector
}

func NewAggregator() *Aggregator {
	return &Aggregator{
		detectors: []Detector{
			newDPIDetector(),       // DPI 优先：应用层协议签名匹配
			NewVMessDetector(),
			NewVLESSDetector(),
			NewTrojanDetector(),
			NewHysteria2Detector(),
			NewTuicDetector(),
			NewAnytlsDetector(),
			newOpenGFWFETDetector(), // OpenGFW FET：全加密流量检测（USENIX 2023）
			NewShadowsocksDetector(), // 放最后，置信度低
		},
	}
}

// Detect 检测协议，返回置信度最高的结果
func (a *Aggregator) Detect(f *flow.TCPFlow) *Result {
	var best *Result
	for _, d := range a.detectors {
		r := d.Detect(f)
		if r == nil {
			continue
		}
		if best == nil || r.Confidence > best.Confidence {
			best = r
		}
	}
	return best
}
