package capture

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"protocol-analyzer/flow"
	"protocol-analyzer/protocols"
	"protocol-analyzer/protocols/dpi"
)

// flowKey 返回连接的规范键（双向共用一个键）
func flowKey(k flow.ConnKey) string {
	s1 := k.SrcIP.String() + ":" + fmt.Sprintf("%d", k.SrcPort) + "-" + k.DstIP.String() + ":" + fmt.Sprintf("%d", k.DstPort)
	s2 := k.DstIP.String() + ":" + fmt.Sprintf("%d", k.DstPort) + "-" + k.SrcIP.String() + ":" + fmt.Sprintf("%d", k.SrcPort)
	if s1 < s2 {
		return s1
	}
	return s2
}

// OnProtocolDetected 协议检测到时的回调，f 为流数据（含 ClientBytes 等），用于获取数据流量与二进制内容
type OnProtocolDetected func(connKey flow.ConnKey, f *flow.TCPFlow, result *protocols.Result)

// OnUDPDetected UDP 协议检测到时的回调，payload 为该 UDP 包的有效载荷
type OnUDPDetected func(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte, result *protocols.UDPResult)

// Config 抓包配置
type Config struct {
	Device        string
	Filter        string
	MaxFlows      int
	LocalIPs      []net.IP // 本机 IP 列表，用于判断流入/流出方向
	OnDetected    OnProtocolDetected
	OnUDPDetected OnUDPDetected
	// Ctx 若设置，取消时 Capture 将优雅退出
	Ctx context.Context
}

// Capture 启动实时抓包
func Capture(cfg Config) error {
	if cfg.Device == "" {
		devs, err := pcap.FindAllDevs()
		if err != nil {
			return fmt.Errorf("枚举网卡失败: %w", err)
		}
		for i, d := range devs {
			log.Printf("[%d] %s", i, d.Name)
			for _, addr := range d.Addresses {
				log.Printf("    %s", addr.IP)
			}
		}
		return fmt.Errorf("请使用 -i 指定网卡，例如: -i eth0 或 -i any")
	}

	handle, err := pcap.OpenLive(cfg.Device, 65535, true, pcap.BlockForever)
	if err != nil {
		return fmt.Errorf("打开网卡失败: %w", err)
	}
	defer handle.Close()

	if cfg.Filter != "" {
		if err := handle.SetBPFFilter(cfg.Filter); err != nil {
			return fmt.Errorf("设置 BPF 过滤失败: %w", err)
		}
	} else {
		handle.SetBPFFilter("tcp or udp")
	}

	tracker := flow.NewTracker(cfg.MaxFlows)
	agg := protocols.NewAggregator()
	var reportedMu sync.Mutex
	reported := make(map[string]bool)

	src := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := src.Packets()

	for {
		var pkt gopacket.Packet
		if cfg.Ctx != nil {
			select {
			case pkt = <-packets:
				// 收到包，继续处理
			case <-cfg.Ctx.Done():
				return nil
			}
		} else {
			var ok bool
			pkt, ok = <-packets
			if !ok {
				return nil
			}
		}
		if n := pkt.NetworkLayer(); n == nil {
			continue
		}

		var srcIP, dstIP net.IP
		var srcPort, dstPort uint16
		var payload []byte

		switch v := pkt.NetworkLayer().(type) {
		case *layers.IPv4:
			srcIP = v.SrcIP
			dstIP = v.DstIP
		case *layers.IPv6:
			srcIP = v.SrcIP
			dstIP = v.DstIP
		default:
			continue
		}

		if tcp := pkt.Layer(layers.LayerTypeTCP); tcp != nil {
			t := tcp.(*layers.TCP)
			srcPort = uint16(t.SrcPort)
			dstPort = uint16(t.DstPort)
			if t.Payload != nil {
				payload = t.Payload
			}
		} else if udp := pkt.Layer(layers.LayerTypeUDP); udp != nil {
			u := udp.(*layers.UDP)
			srcPort = uint16(u.SrcPort)
			dstPort = uint16(u.DstPort)
			// 仅监控常用流量转发端口 1000-65535（目标端口或源端口在该范围内）
			inPortRange := (dstPort >= 1000 && dstPort <= 65535) || (srcPort >= 1000 && srcPort <= 65535)
			if inPortRange && u.Payload != nil && cfg.OnUDPDetected != nil {
				var r *protocols.UDPResult
				if len(u.Payload) >= 6 {
					r = protocols.DetectQUIC(u.Payload) // QUIC 先，提供 Hysteria2/Tuic 信息
				}
				if r == nil && len(u.Payload) >= 2 {
					if dr := dpi.DetectUDP(u.Payload); dr != nil {
						r = &protocols.UDPResult{Protocol: dr.Protocol, Confidence: dr.Confidence, Detail: dr.Detail}
					}
				}
				if r != nil {
					cfg.OnUDPDetected(srcIP, dstIP, srcPort, dstPort, u.Payload, r)
				}
			}
			continue
		} else {
			continue
		}

		k := flow.ConnKey{SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort}

		// 仅监控常用流量转发端口 1000-65535（目标端口或源端口在该范围内）
		inPortRange := (dstPort >= 1000 && dstPort <= 65535) || (srcPort >= 1000 && srcPort <= 65535)
		if inPortRange && len(payload) > 0 {
			f, _, ready := tracker.AddPayload(k, payload)
			if ready && f != nil && cfg.OnDetected != nil {
				ck := flowKey(k)
				reportedMu.Lock()
				already := reported[ck]
				if !already {
					reported[ck] = true
				}
				reportedMu.Unlock()
				if !already {
					result := agg.Detect(f)
					if result != nil {
						cfg.OnDetected(k, f, result)
					}
				}
			}
		}
	}

	return nil
}
