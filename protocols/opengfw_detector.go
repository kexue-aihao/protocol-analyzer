package protocols

import (
	"math/bits"
	"protocol-analyzer/flow"
)

// opengfwFETDetector FET 全加密流量检测器（OpenGFW/USENIX 2023 论文，避免 opengfw 子包导入循环）
type opengfwFETDetector struct{}

func newOpenGFWFETDetector() *opengfwFETDetector {
	return &opengfwFETDetector{}
}

func (d *opengfwFETDetector) Name() string {
	return "OpenGFW-FET"
}

func (d *opengfwFETDetector) Detect(f *flow.TCPFlow) *Result {
	data := f.ClientBytes
	if len(data) < 16 {
		return nil
	}
	// Ex1: 每字节平均置位比特数 (0-8)
	pop := 0
	for _, b := range data {
		pop += bits.OnesCount8(b)
	}
	ex1 := float64(pop) / float64(len(data))
	// Ex2: 首 6 字节是否全为可打印 ASCII
	ex2 := true
	for i := 0; i < 6 && i < len(data); i++ {
		if data[i] < 0x20 || data[i] > 0x7e {
			ex2 = false
			break
		}
	}
	// Ex3: 可打印 ASCII 占比
	printable := 0
	for _, b := range data {
		if b >= 0x20 && b <= 0x7e {
			printable++
		}
	}
	ex3 := float64(printable) / float64(len(data))
	// Ex5: 常见协议指纹
	ex5 := fetKnownProtocolFingerprint(data)
	// Yes: 综合判定（USENIX 论文启发式）
	yes := !ex5 && !ex2 && ex1 >= 3.4 && ex1 <= 4.6 && ex3 < 0.3
	if !yes {
		return nil
	}
	return &Result{
		Protocol:   "FullyEncrypted",
		Confidence: 80,
		Detail:     "FET:Shadowsocks/VMess/Obfs4 疑似全加密流量",
	}
}

func fetKnownProtocolFingerprint(data []byte) bool {
	if len(data) < 6 {
		return false
	}
	if data[0] == 0x16 && data[1] == 0x03 && (data[2] == 0x01 || data[2] == 0x02 || data[2] == 0x03) {
		return true // TLS
	}
	methods := [][]byte{
		[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
		[]byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "), []byte("HTTP/"),
	}
	for _, m := range methods {
		if len(data) >= len(m) && string(data[:len(m)]) == string(m) {
			return true
		}
	}
	if len(data) >= 7 && string(data[:7]) == "SSH-2.0" {
		return true
	}
	return false
}
