package protocols

import (
	"protocol-analyzer/flow"
	"protocol-analyzer/protocols/dpi"
)

// dpiDetector DPI TCP 检测器
type dpiDetector struct{}

func newDPIDetector() *dpiDetector {
	return &dpiDetector{}
}

func (d *dpiDetector) Name() string {
	return "DPI-TCP"
}

func (d *dpiDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 4 {
		return nil
	}
	sig := dpi.Match(data, dpi.TCPSignatures)
	if sig == nil {
		return nil
	}
	return &Result{
		Protocol:   sig.Protocol,
		Confidence: sig.Confidence,
		Detail:     "DPI:" + sig.Detail,
	}
}
